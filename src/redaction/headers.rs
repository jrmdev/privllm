// HTTP header-value redaction: handles auth headers, cookie pairs, and
// generic header values using regex-based matching.
use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::config::RewriteCategory;

use super::aliases::{is_generated_alias, random_suffix};
use super::{MappingStore, RewriteEvent, RewriteEventDirection};

pub(crate) static HEADER_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)^([ \t]*(?:authorization|cookie|x-api-key|api-key|x-auth-token)[ \t]*:[ \t]*)([^\r\n]+)",
    )
    .expect("valid header regex")
});
pub(crate) static COOKIE_PAIR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([!#$%&'*+.^_`|~0-9A-Za-z-]+)=([^;\s]+)").expect("valid cookie"));
pub(crate) static HEADER_AUTH_VALUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(\s*)(basic|bearer)(\s+)(\S+)(\s*)$").expect("valid header auth regex")
});

/// Redacts sensitive header values (auth tokens, cookies, API keys) in text.
pub(crate) fn apply_headers(
    namespace: &str,
    store: &MappingStore,
    output: &mut String,
    events: &mut Vec<RewriteEvent>,
) {
    let current = output.clone();
    let mut changed = false;
    let next = HEADER_LINE_RE.replace_all(&current, |caps: &Captures<'_>| {
        let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        let Some(value) = caps.get(2).map(|m| m.as_str()) else {
            return caps.get(0).unwrap().as_str().to_string();
        };
        let redacted = redact_header_value(namespace, store, events, value);
        if redacted == value {
            return caps.get(0).unwrap().as_str().to_string();
        }
        changed = true;
        format!("{prefix}{redacted}")
    });
    if changed {
        *output = next.into_owned();
    }
}

/// Redacts a single header value: handles auth credentials, cookie pairs, and generic values.
fn redact_header_value(
    namespace: &str,
    store: &MappingStore,
    events: &mut Vec<RewriteEvent>,
    original: &str,
) -> String {
    if let Some(caps) = HEADER_AUTH_VALUE_RE.captures(original) {
        let leading = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        let scheme = caps.get(2).map(|m| m.as_str()).unwrap_or("Basic");
        let spacing = caps.get(3).map(|m| m.as_str()).unwrap_or(" ");
        let credential = caps.get(4).map(|m| m.as_str()).unwrap_or_default();
        let trailing = caps.get(5).map(|m| m.as_str()).unwrap_or_default();
        if is_generated_alias(credential) {
            return original.to_string();
        }
        let redacted = store.get_or_insert(namespace, RewriteCategory::Header, credential, || {
            format!("auth-{}", random_suffix())
        });
        if redacted != credential {
            events.push(RewriteEvent {
                direction: RewriteEventDirection::OutboundRedact,
                category: RewriteCategory::Header,
                original: credential.to_string(),
                redacted: redacted.clone(),
            });
        }
        return format!("{leading}{scheme}{spacing}{redacted}{trailing}");
    }

    let mut saw_cookie_pair = false;
    let mut cookie_changed = false;
    let redacted_cookie = COOKIE_PAIR_RE
        .replace_all(original, |caps: &Captures<'_>| {
            saw_cookie_pair = true;
            let name = caps.get(1).map(|m| m.as_str()).unwrap_or("cookie");
            let value = caps.get(2).map(|m| m.as_str()).unwrap_or_default();
            if is_generated_alias(value) {
                return caps.get(0).unwrap().as_str().to_string();
            }
            let redacted = store.get_or_insert(namespace, RewriteCategory::Header, value, || {
                format!("cookie-{}", random_suffix())
            });
            if redacted != value {
                cookie_changed = true;
                events.push(RewriteEvent {
                    direction: RewriteEventDirection::OutboundRedact,
                    category: RewriteCategory::Header,
                    original: value.to_string(),
                    redacted: redacted.clone(),
                });
            }
            format!("{name}={redacted}")
        })
        .into_owned();
    if saw_cookie_pair {
        return redacted_cookie;
    }

    if is_generated_alias(original) {
        return original.to_string();
    }
    let redacted = store.get_or_insert(namespace, RewriteCategory::Header, original, || {
        format!("header-{}", random_suffix())
    });
    if redacted != original {
        events.push(RewriteEvent {
            direction: RewriteEventDirection::OutboundRedact,
            category: RewriteCategory::Header,
            original: original.to_string(),
            redacted: redacted.clone(),
        });
    }
    redacted
}
