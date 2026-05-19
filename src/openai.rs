// OpenAI-specific helpers: streaming detection and hop-by-hop header stripping.
use serde_json::Value;

/// Returns true if the request body has `"stream": true`.
pub fn is_streaming_request(value: &Value) -> bool {
    value
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Removes connection, content-length, host, and transfer-encoding headers.
pub fn strip_hop_by_hop_headers(headers: &mut reqwest::header::HeaderMap) {
    for name in [
        reqwest::header::CONNECTION,
        reqwest::header::CONTENT_LENGTH,
        reqwest::header::HOST,
        reqwest::header::TRANSFER_ENCODING,
    ] {
        headers.remove(name);
    }
}
