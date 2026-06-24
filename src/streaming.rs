// SSE stream restoration: buffers chunks, restores redacted content, and
// captures assistant message state for reasoning-content replay.
use std::collections::HashMap;

use bytes::Bytes;
use serde_json::{Value, json};

use crate::{mapping::MappingStore, redaction::Redactor, replay::ReplayStore};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum StreamFieldKey {
    ChoiceContent {
        choice_index: usize,
    },
    ToolCallArguments {
        choice_index: usize,
        tool_call_index: usize,
    },
    LegacyFunctionCallArguments {
        choice_index: usize,
    },
    ResponseFunctionCallArgumentsDelta {
        item_id: Option<String>,
        output_index: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamFieldKind {
    Content,
    Arguments,
}

#[derive(Clone)]
struct StreamFieldDescriptor {
    key: StreamFieldKey,
    kind: StreamFieldKind,
    text: String,
}

struct StreamFieldState {
    kind: StreamFieldKind,
    buffer: String,
    template: Value,
}

pub struct SseRestorer {
    namespace: String,
    store: MappingStore,
    replay: ReplayStore,
    redactor: Redactor,
    raw_buffer: Vec<u8>,
    field_states: HashMap<StreamFieldKey, StreamFieldState>,
    field_order: Vec<StreamFieldKey>,
    replay_states: HashMap<usize, ReplayMessageState>,
}

impl SseRestorer {
    /// Creates a new SseRestorer for the given namespace and stores.
    pub fn new(namespace: String, store: MappingStore, replay: ReplayStore) -> Self {
        Self {
            namespace,
            store,
            replay,
            redactor: Redactor::new(Default::default(), Vec::new()),
            raw_buffer: Vec::new(),
            field_states: HashMap::new(),
            field_order: Vec::new(),
            replay_states: HashMap::new(),
        }
    }

    /// Buffers raw bytes, splits on SSE frame boundaries, and processes each frame.
    pub fn process_bytes(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.raw_buffer.extend_from_slice(bytes);
        let mut output = Vec::new();

        while let Some(idx) = self
            .raw_buffer
            .windows(2)
            .position(|window| window == b"\n\n")
        {
            let frame = self.raw_buffer[..idx].to_vec();
            self.raw_buffer.drain(..idx + 2);
            output.extend(self.process_frame_bytes(&frame));
            output.extend_from_slice(b"\n\n");
        }

        output
    }

    /// Processes a single streaming chunk, extracting and restoring content.
    pub fn process_chunk(&mut self, chunk: Result<Bytes, reqwest::Error>) -> Vec<u8> {
        match chunk {
            Ok(bytes) => self.process_bytes(&bytes),
            Err(_) => Vec::new(),
        }
    }

    /// Flushes remaining buffered frames and persists replay state.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.raw_buffer.is_empty() {
            let frame = std::mem::take(&mut self.raw_buffer);
            out.extend(self.process_frame_bytes(&frame));
            out.extend_from_slice(b"\n\n");
        }

        for key in self.field_order.clone() {
            let Some(state) = self.field_states.get_mut(&key) else {
                continue;
            };
            if state.buffer.is_empty() {
                continue;
            }
            let content = std::mem::take(&mut state.buffer);
            let template = state.template.clone();
            let (restored, _) = self
                .redactor
                .restore_text(&self.namespace, &self.store, &content);
            let mut frame = template;
            if set_field_by_key(&mut frame, &key, &restored) {
                out.extend(format!("data: {}\n\n", frame).into_bytes());
            }
        }

        self.persist_replay_messages();

        out
    }

    /// Parses a single SSE frame, restores redacted fields, and returns the rewritten frame.
    fn process_frame_bytes(&mut self, frame: &[u8]) -> Vec<u8> {
        let Ok(frame) = std::str::from_utf8(frame) else {
            return frame.to_vec();
        };
        self.process_frame(frame)
    }

    /// Parses a single SSE frame, restores redacted fields, and returns the rewritten frame.
    fn process_frame(&mut self, frame: &str) -> Vec<u8> {
        let Some(data) = frame.strip_prefix("data: ") else {
            return frame.as_bytes().to_vec();
        };
        if data.trim() == "[DONE]" {
            let mut out = self.finish();
            out.extend_from_slice(frame.as_bytes());
            return out;
        }

        let Ok(mut json) = serde_json::from_str::<Value>(data) else {
            return frame.as_bytes().to_vec();
        };
        let original = json.clone();
        let fields = collect_stream_fields(&original);
        if fields.is_empty() {
            self.capture_replay_state(&json);
            if stream_frame_is_terminal(&json) {
                self.persist_replay_messages();
            }
            return frame.as_bytes().to_vec();
        }

        for descriptor in fields {
            let rewritten = self.rewrite_stream_field(&descriptor, &original);
            if !set_field_by_key(&mut json, &descriptor.key, &rewritten) {
                return frame.as_bytes().to_vec();
            }
        }

        self.capture_replay_state(&json);
        if stream_frame_is_terminal(&json) {
            self.persist_replay_messages();
        }

        format!("data: {}", json).into_bytes()
    }

    /// Accumulates streaming field content and restores redacted values at word/argument boundaries.
    fn rewrite_stream_field(
        &mut self,
        descriptor: &StreamFieldDescriptor,
        template: &Value,
    ) -> String {
        let state = self
            .field_states
            .entry(descriptor.key.clone())
            .or_insert_with(|| {
                self.field_order.push(descriptor.key.clone());
                StreamFieldState {
                    kind: descriptor.kind,
                    buffer: String::new(),
                    template: template.clone(),
                }
            });
        state.kind = descriptor.kind;
        state.template = template.clone();
        state.buffer.push_str(&descriptor.text);

        let split_at = match state.kind {
            StreamFieldKind::Content => last_word_boundary(&state.buffer),
            StreamFieldKind::Arguments => last_argument_boundary(&state.buffer),
        };
        let flush_at = if state.buffer.len() > 65_536 {
            split_at.unwrap_or(state.buffer.len())
        } else if let Some(at) = split_at {
            at
        } else {
            return String::new();
        };

        let flush = state.buffer[..flush_at].to_string();
        state.buffer = state.buffer[flush_at..].to_string();
        let (restored, _) = self
            .redactor
            .restore_text(&self.namespace, &self.store, &flush);
        restored
    }
}

#[derive(Default)]
struct ReplayMessageState {
    content: String,
    saw_nonempty_content: bool,
    reasoning_content: String,
    tool_calls: HashMap<usize, ReplayToolCallState>,
}

#[derive(Default)]
struct ReplayToolCallState {
    id: Option<String>,
    kind: Option<String>,
    function_name: Option<String>,
    arguments: String,
}

impl SseRestorer {
    /// Captures assistant message state (content, reasoning, tool calls) from a stream frame.
    fn capture_replay_state(&mut self, value: &Value) {
        let Some(choices) = value.get("choices").and_then(Value::as_array) else {
            return;
        };

        for (choice_index, choice) in choices.iter().enumerate() {
            let Some(delta) = choice.get("delta") else {
                continue;
            };
            let state = self.replay_states.entry(choice_index).or_default();

            if let Some(content) = delta.get("content").and_then(Value::as_str)
                && !content.is_empty()
            {
                state.saw_nonempty_content = true;
                state.content.push_str(content);
            }

            if let Some(reasoning_content) = delta.get("reasoning_content").and_then(Value::as_str)
            {
                state.reasoning_content.push_str(reasoning_content);
            }

            if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for (tool_call_index, tool_call) in tool_calls.iter().enumerate() {
                    let index = tool_call
                        .get("index")
                        .and_then(Value::as_u64)
                        .map(|value| value as usize)
                        .unwrap_or(tool_call_index);
                    let tool_state = state.tool_calls.entry(index).or_default();
                    if let Some(id) = tool_call.get("id").and_then(Value::as_str) {
                        tool_state.id = Some(id.to_string());
                    }
                    if let Some(kind) = tool_call.get("type").and_then(Value::as_str) {
                        tool_state.kind = Some(kind.to_string());
                    }
                    if let Some(function) = tool_call.get("function") {
                        if let Some(name) = function.get("name").and_then(Value::as_str) {
                            tool_state.function_name = Some(name.to_string());
                        }
                        if let Some(arguments) = function.get("arguments").and_then(Value::as_str) {
                            tool_state.arguments.push_str(arguments);
                        }
                    }
                }
            }
        }
    }

    /// Persists captured assistant messages with reasoning content to the replay store.
    fn persist_replay_messages(&mut self) {
        for (_, state) in std::mem::take(&mut self.replay_states) {
            if state.reasoning_content.is_empty() || state.tool_calls.is_empty() {
                continue;
            }
            let mut tool_calls = state.tool_calls.into_iter().collect::<Vec<_>>();
            tool_calls.sort_by_key(|(index, _)| *index);
            let tool_calls = tool_calls
                .into_iter()
                .map(|(_, tool_call)| {
                    json!({
                        "id": tool_call.id,
                        "type": tool_call.kind.unwrap_or_else(|| "function".to_string()),
                        "function": {
                            "name": tool_call.function_name,
                            "arguments": tool_call.arguments,
                        }
                    })
                })
                .collect::<Vec<_>>();
            let message = json!({
                "role": "assistant",
                "content": if state.saw_nonempty_content {
                    Value::String(state.content)
                } else {
                    Value::Null
                },
                "reasoning_content": state.reasoning_content,
                "tool_calls": tool_calls,
            });
            self.replay
                .remember_assistant_message(&self.namespace, &message);
        }
    }
}

/// Collects all streamable text fields (content, tool args) from an SSE data frame.
fn collect_stream_fields(value: &Value) -> Vec<StreamFieldDescriptor> {
    let mut fields = Vec::new();

    if let Some(choices) = value.get("choices").and_then(Value::as_array) {
        for (choice_index, choice) in choices.iter().enumerate() {
            let Some(delta) = choice.get("delta") else {
                continue;
            };

            if let Some(content) = delta.get("content").and_then(Value::as_str) {
                fields.push(StreamFieldDescriptor {
                    key: StreamFieldKey::ChoiceContent { choice_index },
                    kind: StreamFieldKind::Content,
                    text: content.to_string(),
                });
            }

            if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for (tool_call_index, tool_call) in tool_calls.iter().enumerate() {
                    if let Some(arguments) = tool_call
                        .get("function")
                        .and_then(|function| function.get("arguments"))
                        .and_then(Value::as_str)
                    {
                        fields.push(StreamFieldDescriptor {
                            key: StreamFieldKey::ToolCallArguments {
                                choice_index,
                                tool_call_index,
                            },
                            kind: StreamFieldKind::Arguments,
                            text: arguments.to_string(),
                        });
                    }
                }
            }

            if let Some(arguments) = delta
                .get("function_call")
                .and_then(|function_call| function_call.get("arguments"))
                .and_then(Value::as_str)
            {
                fields.push(StreamFieldDescriptor {
                    key: StreamFieldKey::LegacyFunctionCallArguments { choice_index },
                    kind: StreamFieldKind::Arguments,
                    text: arguments.to_string(),
                });
            }
        }
    }

    if value.get("type").and_then(Value::as_str) == Some("response.function_call_arguments.delta")
        && let Some(delta) = value.get("delta").and_then(Value::as_str)
    {
        fields.push(StreamFieldDescriptor {
            key: StreamFieldKey::ResponseFunctionCallArgumentsDelta {
                item_id: value
                    .get("item_id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                output_index: value.get("output_index").and_then(Value::as_u64),
            },
            kind: StreamFieldKind::Arguments,
            text: delta.to_string(),
        });
    }

    fields
}

/// Returns true if any choice has a non-null finish_reason (stream end).
fn stream_frame_is_terminal(value: &Value) -> bool {
    value
        .get("choices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|choice| {
            !choice
                .get("finish_reason")
                .unwrap_or(&Value::Null)
                .is_null()
        })
}

/// Sets a nested JSON field identified by StreamFieldKey to the given text value.
fn set_field_by_key(value: &mut Value, key: &StreamFieldKey, text: &str) -> bool {
    match key {
        StreamFieldKey::ChoiceContent { choice_index } => value
            .get_mut("choices")
            .and_then(Value::as_array_mut)
            .and_then(|choices| choices.get_mut(*choice_index))
            .and_then(|choice| choice.get_mut("delta"))
            .and_then(|delta| delta.get_mut("content"))
            .map(|slot| *slot = Value::String(text.to_string()))
            .is_some(),
        StreamFieldKey::ToolCallArguments {
            choice_index,
            tool_call_index,
        } => value
            .get_mut("choices")
            .and_then(Value::as_array_mut)
            .and_then(|choices| choices.get_mut(*choice_index))
            .and_then(|choice| choice.get_mut("delta"))
            .and_then(|delta| delta.get_mut("tool_calls"))
            .and_then(Value::as_array_mut)
            .and_then(|tool_calls| tool_calls.get_mut(*tool_call_index))
            .and_then(|tool_call| tool_call.get_mut("function"))
            .and_then(|function| function.get_mut("arguments"))
            .map(|slot| *slot = Value::String(text.to_string()))
            .is_some(),
        StreamFieldKey::LegacyFunctionCallArguments { choice_index } => value
            .get_mut("choices")
            .and_then(Value::as_array_mut)
            .and_then(|choices| choices.get_mut(*choice_index))
            .and_then(|choice| choice.get_mut("delta"))
            .and_then(|delta| delta.get_mut("function_call"))
            .and_then(|function_call| function_call.get_mut("arguments"))
            .map(|slot| *slot = Value::String(text.to_string()))
            .is_some(),
        StreamFieldKey::ResponseFunctionCallArgumentsDelta { .. } => value
            .get_mut("delta")
            .map(|slot| *slot = Value::String(text.to_string()))
            .is_some(),
    }
}

/// Finds the last whitespace boundary in a string (for flush-point detection).
fn last_word_boundary(input: &str) -> Option<usize> {
    input
        .char_indices()
        .filter(|(_, ch)| ch.is_whitespace())
        .map(|(idx, ch)| idx + ch.len_utf8())
        .next_back()
}

/// Finds the last safe boundary (whitespace/delimiter) in JSON arguments without breaking strings.
fn last_argument_boundary(input: &str) -> Option<usize> {
    let mut in_string = false;
    let mut escape = false;
    let mut best = None;
    for (idx, ch) in input.char_indices() {
        if in_string {
            if escape {
                escape = false;
                continue;
            }
            if ch == '\\' {
                escape = true;
                continue;
            }
            if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            continue;
        }
        if ch.is_whitespace() || matches!(ch, ',' | '}' | ']' | ')') {
            best = Some(idx + ch.len_utf8());
        }
    }
    best
}
