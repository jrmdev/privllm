// Stores reasoning content from streaming responses and re-injects it
// into follow-up requests containing matching tool-call messages.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use dashmap::DashMap;
use serde_json::{Map, Value, json};

#[derive(Clone)]
pub struct ReplayStore {
    inner: Arc<ReplayInner>,
}

struct ReplayInner {
    ttl: Duration,
    reasoning_by_message: DashMap<ReplayKey, ReplayEntry>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ReplayKey {
    namespace: String,
    fingerprint: String,
}

#[derive(Clone, Debug)]
struct ReplayEntry {
    reasoning_content: String,
    expires_at: Instant,
}

impl ReplayStore {
    /// Creates an empty ReplayStore with the given TTL.
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Arc::new(ReplayInner {
                ttl,
                reasoning_by_message: DashMap::new(),
            }),
        }
    }

    /// Spawns a background task that periodically removes expired entries.
    pub fn start_background_cleanup(&self) {
        let store = self.clone();
        let period = self.inner.ttl.max(Duration::from_secs(1)) / 4;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(period);
            loop {
                interval.tick().await;
                store.cleanup_expired();
            }
        });
    }

    /// Injects previously stored reasoning_content back into assistant messages in a chat request.
    pub fn inject_chat_reasoning(&self, namespace: &str, request: &mut Value) {
        let Some(messages) = request.get_mut("messages").and_then(Value::as_array_mut) else {
            return;
        };

        for message in messages {
            let Some(map) = message.as_object_mut() else {
                continue;
            };
            if map.get("role").and_then(Value::as_str) != Some("assistant") {
                continue;
            }
            if !map.contains_key("tool_calls") || map.contains_key("reasoning_content") {
                continue;
            }
            let Some(fingerprint) = assistant_message_fingerprint_map(map, true) else {
                continue;
            };
            let entry = self
                .inner
                .reasoning_by_message
                .get(&ReplayKey::new(namespace, &fingerprint))
                .or_else(|| {
                    assistant_message_fingerprint_map(map, false).and_then(|fingerprint| {
                        self.inner
                            .reasoning_by_message
                            .get(&ReplayKey::new(namespace, &fingerprint))
                    })
                });
            let Some(entry) = entry else {
                continue;
            };
            if entry.expires_at <= Instant::now() {
                continue;
            }
            map.insert(
                "reasoning_content".to_string(),
                Value::String(entry.reasoning_content.clone()),
            );
        }
    }

    /// Extracts the assistant message from a chat response and stores its reasoning_content.
    pub fn remember_chat_response(&self, namespace: &str, response: &Value) {
        let Some(message) = response
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
            .and_then(|choice| choice.get("message"))
        else {
            return;
        };
        self.remember_assistant_message(namespace, message);
    }

    /// Stores reasoning_content from an assistant message, keyed by normalized fingerprint.
    pub fn remember_assistant_message(&self, namespace: &str, message: &Value) {
        let Some(reasoning_content) = message.get("reasoning_content").and_then(Value::as_str)
        else {
            return;
        };
        if reasoning_content.is_empty() {
            return;
        }
        let Some(fingerprint) = assistant_message_fingerprint(message, true) else {
            return;
        };
        let entry = ReplayEntry {
            reasoning_content: reasoning_content.to_string(),
            expires_at: Instant::now() + self.inner.ttl,
        };
        self.inner
            .reasoning_by_message
            .insert(ReplayKey::new(namespace, &fingerprint), entry.clone());
        if let Some(fingerprint) = assistant_message_fingerprint(message, false) {
            self.inner
                .reasoning_by_message
                .insert(ReplayKey::new(namespace, &fingerprint), entry);
        }
    }

    /// Removes all entries whose TTL has expired.
    fn cleanup_expired(&self) {
        let now = Instant::now();
        self.inner
            .reasoning_by_message
            .retain(|_, entry| entry.expires_at > now);
    }
}

/// Computes a stable JSON fingerprint for an assistant message based on role, tool_calls, and optional content.
fn assistant_message_fingerprint(message: &Value, include_content: bool) -> Option<String> {
    assistant_message_fingerprint_map(message.as_object()?, include_content)
}

/// Computes fingerprint from an assistant message as a Map.
fn assistant_message_fingerprint_map(
    message: &Map<String, Value>,
    include_content: bool,
) -> Option<String> {
    if message.get("role").and_then(Value::as_str) != Some("assistant") {
        return None;
    }
    let tool_calls = normalized_tool_calls(message.get("tool_calls")?)?;
    let content = if include_content {
        canonical_assistant_content(message.get("content"))
    } else {
        Value::Null
    };
    serde_json::to_string(&json!({
        "role": "assistant",
        "content": content,
        "tool_calls": tool_calls,
    }))
    .ok()
}

/// Normalizes assistant content: null or empty strings become Null.
fn canonical_assistant_content(content: Option<&Value>) -> Value {
    match content {
        None | Some(Value::Null) => Value::Null,
        Some(Value::String(text)) if text.is_empty() => Value::Null,
        Some(other) => other.clone(),
    }
}

/// Normalizes a tool_calls array by applying normalized_tool_call to each element.
fn normalized_tool_calls(tool_calls: &Value) -> Option<Value> {
    let items = tool_calls.as_array()?;
    Some(Value::Array(
        items.iter().map(normalized_tool_call).collect::<Vec<_>>(),
    ))
}

/// Normalizes a single tool call: extracts id, type, function name, and canonicalizes arguments.
fn normalized_tool_call(tool_call: &Value) -> Value {
    let Some(map) = tool_call.as_object() else {
        return tool_call.clone();
    };

    let mut normalized = Map::new();
    if let Some(id) = map.get("id").and_then(Value::as_str) {
        normalized.insert("id".to_string(), Value::String(id.to_string()));
    }
    if let Some(kind) = map.get("type").and_then(Value::as_str) {
        normalized.insert("type".to_string(), Value::String(kind.to_string()));
    }
    if let Some(function) = map.get("function").and_then(Value::as_object) {
        let mut normalized_function = Map::new();
        if let Some(name) = function.get("name").and_then(Value::as_str) {
            normalized_function.insert("name".to_string(), Value::String(name.to_string()));
        }
        if let Some(arguments) = function.get("arguments").and_then(Value::as_str) {
            normalized_function.insert(
                "arguments".to_string(),
                Value::String(canonicalize_tool_call_arguments(arguments)),
            );
        }
        if !normalized_function.is_empty() {
            normalized.insert("function".to_string(), Value::Object(normalized_function));
        }
    }

    Value::Object(normalized)
}

/// Normalizes JSON tool-call arguments (re-encodes with sorted keys).
fn canonicalize_tool_call_arguments(arguments: &str) -> String {
    match serde_json::from_str::<Value>(arguments) {
        Ok(value) => serde_json::to_string(&canonicalize_json(value))
            .unwrap_or_else(|_| arguments.to_string()),
        Err(_) => arguments.trim().to_string(),
    }
}

/// Recursively sorts object keys for deterministic JSON comparison.
fn canonicalize_json(value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_json).collect()),
        Value::Object(map) => {
            let mut entries = map.into_iter().collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let mut normalized = Map::new();
            for (key, value) in entries {
                normalized.insert(key, canonicalize_json(value));
            }
            Value::Object(normalized)
        }
        other => other,
    }
}

impl ReplayKey {
    fn new(namespace: &str, fingerprint: &str) -> Self {
        Self {
            namespace: namespace.to_string(),
            fingerprint: fingerprint.to_string(),
        }
    }
}
