// HTTP router, proxying, and request/response redaction orchestration.
use std::{convert::Infallible, time::Duration};

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use rand::Rng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    config::AppConfig,
    mapping::MappingStore,
    openai::{is_streaming_request, strip_hop_by_hop_headers},
    print::{print_events, print_rewritten_prompts},
    redaction::Redactor,
    replay::ReplayStore,
    streaming::SseRestorer,
};

#[derive(Clone)]
pub struct AppState {
    pub config: AppConfig,
    pub mapping: MappingStore,
    pub replay: ReplayStore,
    pub redactor: Redactor,
    client: reqwest::Client,
    print_redacted: bool,
    print_rewritten_prompts: bool,
}

impl AppState {
    /// Creates AppState: loads blacklist, initializes mapping/replay stores, builds HTTP client.
    pub fn new(
        config: AppConfig,
        print_redacted: bool,
        print_rewritten_prompts: bool,
    ) -> anyhow::Result<Self> {
        let blacklist = config.load_blacklist();
        let ttl = Duration::from_secs(config.mapping.ttl_hours.saturating_mul(60 * 60).max(1));
        let mapping = MappingStore::new(ttl);
        let replay = ReplayStore::new(ttl);
        mapping.start_background_cleanup();
        replay.start_background_cleanup();
        Ok(Self {
            redactor: Redactor::new(config.redaction.clone(), blacklist),
            mapping,
            replay,
            client: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(300))
                .pool_idle_timeout(Duration::from_secs(90))
                .build()?,
            config,
            print_redacted,
            print_rewritten_prompts,
        })
    }
}

/// Builds the axum Router with all v1 proxy routes and a fallback.
pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/v1/models", get(proxy_models))
        .route("/v1/models/{model}", get(proxy_model))
        .route("/v1/chat/completions", post(proxy_json_endpoint))
        .route("/v1/responses", post(proxy_json_endpoint))
        .route("/v1/embeddings", post(proxy_json_endpoint))
        .fallback(unsupported)
        .with_state(state)
}

/// Proxies GET /v1/models to the upstream models endpoint.
async fn proxy_models(State(state): State<AppState>, headers: HeaderMap) -> Response {
    forward_get(state, headers, "/models").await
}

/// Proxies GET /v1/models/{model} to the upstream.
async fn proxy_model(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(model): Path<String>,
) -> Response {
    forward_get(state, headers, &format!("/models/{model}")).await
}

/// Handles POST endpoints: redacts request JSON, forwards upstream, then restores response.
async fn proxy_json_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Json(mut body): Json<Value>,
) -> Response {
    let path = uri.path().strip_prefix("/v1").unwrap_or_else(|| uri.path());
    let namespace = namespace_from_headers(&headers);
    if path == "/chat/completions" {
        state.replay.inject_chat_reasoning(&namespace, &mut body);
    }
    let redaction_report = if path == "/chat/completions" {
        state
            .redactor
            .redact_chat_request_json(&namespace, &state.mapping, &mut body)
    } else {
        state
            .redactor
            .redact_json(&namespace, &state.mapping, &mut body)
    };
    if state.print_redacted {
        print_events(&redaction_report.events);
    }
    if state.print_rewritten_prompts {
        print_rewritten_prompts(&body, &redaction_report.events);
    }

    let streaming = is_streaming_request(&body);
    match forward_json(&state, headers, path, &body).await {
        Ok(upstream) if streaming => stream_response(state, namespace, upstream).await,
        Ok(upstream) => restore_response(state, namespace, upstream).await,
        Err(err) => error_response(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

/// Forwards a GET request to the upstream and returns the raw response.
async fn forward_get(state: AppState, headers: HeaderMap, path: &str) -> Response {
    let url = upstream_url(&state.config, path);
    let mut out_headers = headers;
    strip_hop_by_hop_headers(&mut out_headers);
    match state.client.get(url).headers(out_headers).send().await {
        Ok(upstream) => raw_response(upstream).await,
        Err(err) => error_response(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

/// Forwards a POST JSON request to the upstream and returns the response.
async fn forward_json(
    state: &AppState,
    headers: HeaderMap,
    path: &str,
    body: &Value,
) -> reqwest::Result<reqwest::Response> {
    let url = upstream_url(&state.config, path);
    let mut out_headers = headers;
    strip_hop_by_hop_headers(&mut out_headers);
    state
        .client
        .post(url)
        .headers(out_headers)
        .json(body)
        .send()
        .await
}

/// Converts an upstream reqwest response into an axum response by reading the body.
async fn raw_response(upstream: reqwest::Response) -> Response {
    let status = status_from_reqwest(upstream.status());
    let headers = response_headers(upstream.headers());
    match upstream.bytes().await {
        Ok(bytes) => (status, headers, Body::from(bytes)).into_response(),
        Err(err) => error_response(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

/// Restores redacted values in a non-streaming JSON upstream response.
async fn restore_response(
    state: AppState,
    namespace: String,
    upstream: reqwest::Response,
) -> Response {
    let status = status_from_reqwest(upstream.status());
    let headers = response_headers(upstream.headers());
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.contains("application/json"))
        .unwrap_or(false);

    let Ok(bytes) = upstream.bytes().await else {
        return error_response(StatusCode::BAD_GATEWAY, "failed to read upstream response");
    };
    if !is_json || !status.is_success() {
        return (status, headers, Body::from(bytes)).into_response();
    }

    let Ok(mut json) = serde_json::from_slice::<Value>(&bytes) else {
        return (status, headers, Body::from(bytes)).into_response();
    };
    let report = state
        .redactor
        .restore_json(&namespace, &state.mapping, &mut json);
    if is_json {
        state.replay.remember_chat_response(&namespace, &json);
    }
    if state.print_redacted {
        print_events(&report.events);
    }
    match serde_json::to_vec(&json) {
        Ok(body) => (status, headers, Body::from(body)).into_response(),
        Err(err) => error_response(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

/// Wraps an SSE upstream stream with a SseRestorer to restore redacted content.
async fn stream_response(
    state: AppState,
    namespace: String,
    upstream: reqwest::Response,
) -> Response {
    let status = status_from_reqwest(upstream.status());
    let mut headers = response_headers(upstream.headers());
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    let stream = upstream.bytes_stream().boxed();
    let restorer = SseRestorer::new(namespace, state.mapping.clone(), state.replay.clone());
    let body_stream = stream::unfold(
        (stream, restorer, false),
        |(mut stream, mut restorer, done)| async move {
            if done {
                return None;
            }
            if let Some(chunk) = stream.next().await {
                let bytes = restorer.process_chunk(chunk);
                return Some((
                    Ok::<Bytes, Infallible>(Bytes::from(bytes)),
                    (stream, restorer, false),
                ));
            }
            let bytes = restorer.finish();
            Some((
                Ok::<Bytes, Infallible>(Bytes::from(bytes)),
                (stream, restorer, true),
            ))
        },
    );
    (status, headers, Body::from_stream(body_stream)).into_response()
}

/// Returns a 404 for unsupported endpoint paths.
async fn unsupported() -> Response {
    error_response(
        StatusCode::NOT_FOUND,
        "unsupported OpenAI-compatible endpoint in privllm v1",
    )
}

/// Builds a JSON error response with the given status and message.
fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "error": {
                "message": message.into(),
                "type": "privllm_error"
            }
        })),
    )
        .into_response()
}

/// Constructs the full upstream URL by joining base_url with the path.
fn upstream_url(config: &AppConfig, path: &str) -> String {
    format!(
        "{}/{}",
        config.upstream.base_url.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// Strips content-length and transfer-encoding from proxied response headers.
fn response_headers(headers: &HeaderMap) -> HeaderMap {
    let mut out = headers.clone();
    out.remove(header::CONTENT_LENGTH);
    out.remove(header::TRANSFER_ENCODING);
    out
}

/// Converts a reqwest status code to an axum status code.
fn status_from_reqwest(status: reqwest::StatusCode) -> StatusCode {
    StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY)
}

/// Derives a namespace from the Authorization bearer token, or generates an ephemeral one.
fn namespace_from_headers(headers: &HeaderMap) -> String {
    if let Some(bearer) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    {
        return namespace_for_bearer(bearer);
    }
    tracing::warn!(
        "request missing Authorization header; using ephemeral namespace — \
         configure an API key to enable cross-request replay and persistent mappings"
    );
    ephemeral_namespace()
}

/// Generates a random ephemeral namespace (no API key present).
fn ephemeral_namespace() -> String {
    let mut rng = rand::thread_rng();
    let nonce: u64 = rng.r#gen();
    let mut hasher = Sha256::new();
    hasher.update(nonce.to_le_bytes());
    let digest = hasher.finalize();
    digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

/// Computes a deterministic namespace from a bearer token (SHA-256 prefix).
pub fn namespace_for_bearer(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}
