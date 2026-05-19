// Pretty-printing for redaction events and rewritten prompts (stderr output).
use serde_json::Value;

use crate::redaction::{RewriteEvent, RewriteEventDirection};

const BLUE: &str = "\x1b[34m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RESET: &str = "\x1b[0m";

/// Prints redaction/restore events to stderr with color-coded category labels.
pub fn print_events(events: &[RewriteEvent]) {
    for event in events {
        let (color, label, left, right) = match event.direction {
            RewriteEventDirection::OutboundRedact => (
                BLUE,
                "request",
                event.original.as_str(),
                event.redacted.as_str(),
            ),
            RewriteEventDirection::InboundRestore => (
                GREEN,
                "response",
                event.redacted.as_str(),
                event.original.as_str(),
            ),
        };
        eprintln!(
            "{color}{label:<8}{RESET} {:<12} {:<48} -> {}",
            format!("{}", event.category),
            left,
            right
        );
    }
}

pub struct CollectedPrompt {
    pub role: String,
    pub content: String,
}

/// Prints rewritten prompt messages to stderr, highlighting redacted aliases in yellow.
pub fn print_rewritten_prompts(body: &Value, events: &[RewriteEvent]) {
    let prompts = collect_rewritten_prompts(body);
    let count = prompts.len();
    for (index, prompt) in prompts.into_iter().enumerate() {
        eprintln!(
            "{BLUE}{}{RESET} {}",
            prompt.role,
            format_rewritten_prompt(&prompt.content, events)
        );
        if index < count - 1 {
            eprintln!("---");
        }
    }
}

/// Extracts all text content from chat messages, input, and instructions fields.
pub fn collect_rewritten_prompts(body: &Value) -> Vec<CollectedPrompt> {
    let mut prompts = Vec::new();

    if let Some(messages) = body.get("messages").and_then(Value::as_array) {
        for message in messages {
            let role = message
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            if let Some(content) = message.get("content") {
                collect_prompt_strings(&role, content, &mut prompts);
            }
        }
    }
    if let Some(input) = body.get("input") {
        collect_prompt_strings("input", input, &mut prompts);
    }
    if let Some(instructions) = body.get("instructions") {
        collect_prompt_strings("instructions", instructions, &mut prompts);
    }

    prompts
}

/// Replaces redacted aliases in a prompt with yellow-highlighted versions for terminal display.
pub fn format_rewritten_prompt(prompt: &str, events: &[RewriteEvent]) -> String {
    let mut aliases = events
        .iter()
        .filter(|event| {
            event.direction == RewriteEventDirection::OutboundRedact
                && event.original != event.redacted
                && prompt.contains(&event.redacted)
        })
        .map(|event| event.redacted.as_str())
        .collect::<Vec<_>>();
    aliases.sort_unstable_by_key(|alias| std::cmp::Reverse(alias.len()));
    aliases.dedup();

    let mut formatted = prompt.to_string();
    for alias in aliases {
        formatted = formatted.replace(alias, &format!("{YELLOW}{alias}{RESET}"));
    }
    formatted
}

/// Recursively collects text strings from JSON values (handles arrays, objects with text/content fields).
fn collect_prompt_strings(role: &str, value: &Value, prompts: &mut Vec<CollectedPrompt>) {
    match value {
        Value::String(text) => prompts.push(CollectedPrompt {
            role: role.to_string(),
            content: text.clone(),
        }),
        Value::Array(items) => {
            for item in items {
                collect_prompt_strings(role, item, prompts);
            }
        }
        Value::Object(map) => {
            if let Some(text) = map.get("text").and_then(Value::as_str) {
                prompts.push(CollectedPrompt {
                    role: role.to_string(),
                    content: text.to_string(),
                });
            } else if let Some(content) = map.get("content") {
                collect_prompt_strings(role, content, prompts);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{collect_rewritten_prompts, format_rewritten_prompt};
    use crate::{
        config::RewriteCategory,
        redaction::{RewriteEvent, RewriteEventDirection},
    };

    #[test]
    fn collects_prompt_text_from_chat_messages_and_inputs() {
        let payload = json!({
            "messages": [
                {"role": "system", "content": "Keep user-ABC123@example.local safe"},
                {"role": "user", "content": [
                    {"type": "text", "text": "Contact user-ABC123@example.local"},
                    {"type": "image_url", "image_url": {"url": "https://example.com/image.png"}}
                ]}
            ],
            "input": [
                {"role": "user", "content": [{"type": "input_text", "text": "Path /tmp/private-123"}]},
                "Standalone prompt"
            ],
            "instructions": "Reply with user-ABC123@example.local only"
        });

        let prompts = collect_rewritten_prompts(&payload);
        assert_eq!(prompts.len(), 5);
        assert_eq!(prompts[0].role, "system");
        assert_eq!(prompts[0].content, "Keep user-ABC123@example.local safe");
        assert_eq!(prompts[1].role, "user");
        assert_eq!(prompts[1].content, "Contact user-ABC123@example.local");
        assert_eq!(prompts[2].role, "input");
        assert_eq!(prompts[2].content, "Path /tmp/private-123");
        assert_eq!(prompts[3].role, "input");
        assert_eq!(prompts[3].content, "Standalone prompt");
        assert_eq!(prompts[4].role, "instructions");
        assert_eq!(
            prompts[4].content,
            "Reply with user-ABC123@example.local only"
        );
    }

    #[test]
    fn highlights_rewritten_values_in_yellow() {
        let prompt = "Email user-ABC123@example.local from 127.42.0.9";
        let events = vec![
            RewriteEvent {
                direction: RewriteEventDirection::OutboundRedact,
                category: RewriteCategory::Email,
                original: "jane@example.com".to_string(),
                redacted: "user-ABC123@example.local".to_string(),
            },
            RewriteEvent {
                direction: RewriteEventDirection::OutboundRedact,
                category: RewriteCategory::Ip,
                original: "203.0.113.42".to_string(),
                redacted: "127.42.0.9".to_string(),
            },
        ];

        assert_eq!(
            format_rewritten_prompt(prompt, &events),
            "Email \u{1b}[33muser-ABC123@example.local\u{1b}[0m from \u{1b}[33m127.42.0.9\u{1b}[0m"
        );
    }
}
