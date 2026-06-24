// Core redactor: applies regex-based rewrite rules (URLs, emails, IPs, phone
// numbers, credit cards, SSNs, paths, domains, secrets, addresses, names,
// headers, blacklist) to JSON payloads.
use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use reqwest::Url;
use serde_json::Value;

use crate::{
    address_detection,
    config::{RedactionConfig, RewriteCategory},
    mapping::MappingStore,
};

mod aliases;
mod headers;
mod names;
mod paths;

pub(crate) use aliases::{
    alias_domain, alias_ipv4, alias_unc_path, alias_unix_path, alias_url, alias_windows_path,
    is_generated_alias, random_suffix,
};
use headers::apply_headers;
use names::apply_names;
use paths::{apply_unc_paths, apply_unix_paths};

static URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:https?|ftp|wss?|ssh|git|s3|gs|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|file)://[^\s<>'\)\]\}]+")
        .expect("valid url regex")
});
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").expect("valid email regex")
});
static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
        .expect("valid ipv4 regex")
});
static IPV6_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^0-9a-f:])((?:[0-9a-f]{0,4}:){2,}[0-9a-f:]{1,39})(?:$|[^0-9a-f:])")
        .expect("valid ipv6 regex")
});
static PHONE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        (?:^|[^0-9A-Za-z_])
        (
        (?:\+?\d{1,3}[\s.-]?)?
        (?:
            (?:\(\d{2,4}\)|\d{2,4})
            [\s.-]?\d{3}[\s.-]?\d{4}
            |
            \d{4}[\s.-]?\d{3}[\s.-]?\d{3}
        )
        (?:\s*(?:x|ext\.?|extension)\s*\d{1,6})?
        )
        (?:$|[^0-9A-Za-z_])
        ",
    )
    .expect("valid phone regex")
});
static CREDIT_CARD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^0-9A-Za-z_])(\d[\d -]{11,22}\d)(?:$|[^0-9A-Za-z_])")
        .expect("valid credit card regex")
});
static SSN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^\d])(\d{3}[- ]\d{2}[- ]\d{4})(?:$|[^\d])").expect("valid ssn regex")
});
static WINDOWS_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b[A-Z]:\\(?:[^\s\\/:*?"<>|\r\n](?:[^\\/:*?"<>|\r\n]*[^\s\\/:*?"<>|\r\n])?\\?)+"#,
    )
    .expect("valid windows path regex")
});
static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:domain|host|hostname|site)\s*[:=]\s*([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)")
        .expect("valid domain regex")
});
static DOMAIN_ALLOWLIST: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "json-schema.org",
        "openai.com",
        "anthropic.com",
        "opencode.ai",
    ]
    .into_iter()
    .collect()
});
static SECRET_RES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (
            Regex::new(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b").expect("valid regex"),
            "sk",
        ),
        (
            Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b").expect("valid regex"),
            "sk-ant",
        ),
        (
            Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid regex"),
            "AKIA",
        ),
        (
            Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b").expect("valid regex"),
            "ghp",
        ),
        (
            Regex::new(r"\brt_[A-Za-z0-9]{20,}\b").expect("valid regex"),
            "rt",
        ),
        (
            Regex::new(r"\b(?:bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*\b").expect("valid regex"),
            "auth",
        ),
        (
            Regex::new(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
                .expect("valid regex"),
            "jwt",
        ),
        (
            Regex::new(r#"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key)\b\s*[:=]\s*["']?[^"'\s,;}{]{6,}"#)
                .expect("valid regex"),
            "secret",
        ),
        (
            Regex::new(r"(?i)\b[a-f0-9]{32}:[a-f0-9]{32}\b").expect("valid regex"),
            "ntlm",
        ),
    ]
});

#[derive(Clone)]
pub struct Redactor {
    config: RedactionConfig,
    blacklist_regex: Option<Regex>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteEventDirection {
    OutboundRedact,
    InboundRestore,
}

#[derive(Debug, Clone)]
pub struct RewriteEvent {
    pub direction: RewriteEventDirection,
    pub category: RewriteCategory,
    pub original: String,
    pub redacted: String,
}

#[derive(Debug, Clone, Default)]
pub struct RewriteReport {
    pub events: Vec<RewriteEvent>,
}

impl Redactor {
    /// Creates a new Redactor with the given config and blacklist.
    pub fn new(config: RedactionConfig, blacklist: Vec<String>) -> Self {
        let blacklist_regex = build_blacklist_regex(&blacklist);
        Self {
            config,
            blacklist_regex,
        }
    }

    /// Redacts all sensitive values in a JSON value (all string fields).
    pub fn redact_json(
        &self,
        namespace: &str,
        store: &MappingStore,
        value: &mut Value,
    ) -> RewriteReport {
        let mut report = RewriteReport::default();
        self.rewrite_json_strings(value, &mut |text| {
            self.redact_text_and_collect(namespace, store, &mut report, text)
        });
        report
    }

    /// Redacts sensitive values in a chat request JSON, skipping assistant messages.
    pub fn redact_chat_request_json(
        &self,
        namespace: &str,
        store: &MappingStore,
        value: &mut Value,
    ) -> RewriteReport {
        let mut report = RewriteReport::default();
        let Some(messages) = value.get_mut("messages").and_then(Value::as_array_mut) else {
            return report;
        };

        for message in messages {
            let Some(role) = message.get("role").and_then(Value::as_str) else {
                continue;
            };
            if !matches!(role, "user" | "developer" | "tool") {
                continue;
            }
            let Some(content) = message.get_mut("content") else {
                continue;
            };
            self.rewrite_json_strings(content, &mut |text| {
                self.redact_text_and_collect(namespace, store, &mut report, text)
            });
        }
        report
    }

    /// Restores all redacted values in a JSON response back to originals.
    pub fn restore_json(
        &self,
        namespace: &str,
        store: &MappingStore,
        value: &mut Value,
    ) -> RewriteReport {
        let mut report = RewriteReport::default();
        self.rewrite_json_strings(value, &mut |text| {
            let (rewritten, restored) = store.restore_all(namespace, text);
            report
                .events
                .extend(
                    restored
                        .into_iter()
                        .map(|(category, redacted, original)| RewriteEvent {
                            direction: RewriteEventDirection::InboundRestore,
                            category,
                            original,
                            redacted,
                        }),
                );
            rewritten
        });
        report
    }

    /// Restores all redacted aliases in a plain text string.
    pub fn restore_text(
        &self,
        namespace: &str,
        store: &MappingStore,
        text: &str,
    ) -> (String, Vec<RewriteEvent>) {
        let (rewritten, restored) = store.restore_all(namespace, text);
        let events = restored
            .into_iter()
            .map(|(category, redacted, original)| RewriteEvent {
                direction: RewriteEventDirection::InboundRestore,
                category,
                original,
                redacted,
            })
            .collect();
        (rewritten, events)
    }

    /// Applies all enabled redaction rules (URLs, emails, IPs, phone numbers, card numbers, SSNs, paths, secrets, etc.) to a text string.
    pub fn redact_text(
        &self,
        namespace: &str,
        store: &MappingStore,
        input: &str,
    ) -> (String, Vec<RewriteEvent>) {
        let mut output = input.to_string();
        let mut events = Vec::new();

        if self.config.enabled(RewriteCategory::Header) {
            apply_headers(namespace, store, &mut output, &mut events);
        }
        self.apply_simple_rule(
            namespace,
            store,
            &mut output,
            &mut events,
            RewriteCategory::Url,
            &URL_RE,
            |suffix, original| alias_url(original, suffix),
        );
        self.apply_simple_rule(
            namespace,
            store,
            &mut output,
            &mut events,
            RewriteCategory::Email,
            &EMAIL_RE,
            |suffix, _| format!("user-{suffix}@example.local"),
        );
        self.apply_simple_rule(
            namespace,
            store,
            &mut output,
            &mut events,
            RewriteCategory::Ip,
            &IPV4_RE,
            |suffix, _| alias_ipv4(suffix),
        );
        self.apply_simple_rule(
            namespace,
            store,
            &mut output,
            &mut events,
            RewriteCategory::Ip,
            &IPV6_RE,
            |suffix, _| format!("::1:{suffix}"),
        );
        for (regex, prefix) in SECRET_RES.iter() {
            self.apply_simple_rule(
                namespace,
                store,
                &mut output,
                &mut events,
                RewriteCategory::Secret,
                regex,
                |suffix, _| format!("{prefix}-{suffix}"),
            );
        }
        self.apply_simple_rule(
            namespace,
            store,
            &mut output,
            &mut events,
            RewriteCategory::CreditCardNumber,
            &CREDIT_CARD_RE,
            |suffix, _| format!("card-{suffix}"),
        );
        self.apply_simple_rule(
            namespace,
            store,
            &mut output,
            &mut events,
            RewriteCategory::SocialSecurityNumber,
            &SSN_RE,
            |suffix, _| format!("ssn-{suffix}"),
        );
        self.apply_simple_rule(
            namespace,
            store,
            &mut output,
            &mut events,
            RewriteCategory::PhoneNumber,
            &PHONE_RE,
            |suffix, _| format!("phone-{suffix}"),
        );
        if self.config.enabled(RewriteCategory::Path) {
            apply_unix_paths(namespace, store, &mut output, &mut events);
            apply_unc_paths(namespace, store, &mut output, &mut events);
        }
        self.apply_simple_rule(
            namespace,
            store,
            &mut output,
            &mut events,
            RewriteCategory::Path,
            &WINDOWS_PATH_RE,
            |suffix, original| alias_windows_path(original, suffix),
        );
        self.apply_simple_rule(
            namespace,
            store,
            &mut output,
            &mut events,
            RewriteCategory::Domain,
            &DOMAIN_RE,
            |suffix, original| alias_domain(original, suffix),
        );
        if self.config.addresses {
            self.apply_addresses(namespace, store, &mut output, &mut events);
        }
        if self.config.names {
            apply_names(namespace, store, &mut output, &mut events);
        }
        if self.config.blacklist {
            self.apply_blacklist(namespace, store, &mut output, &mut events);
        }

        (output, events)
    }

    /// Applies redact_text and appends events to the report.
    fn redact_text_and_collect(
        &self,
        namespace: &str,
        store: &MappingStore,
        report: &mut RewriteReport,
        text: &str,
    ) -> String {
        let (rewritten, events) = self.redact_text(namespace, store, text);
        report.events.extend(events);
        rewritten
    }

    /// Recursively visits all string values in a JSON tree and applies the rewrite function.
    fn rewrite_json_strings<F>(&self, value: &mut Value, rewrite: &mut F)
    where
        F: FnMut(&str) -> String,
    {
        match value {
            Value::String(text) => {
                *text = rewrite(text);
            }
            Value::Array(items) => {
                for item in items {
                    self.rewrite_json_strings(item, rewrite);
                }
            }
            Value::Object(map) => {
                for item in map.values_mut() {
                    self.rewrite_json_strings(item, rewrite);
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    /// Applies a single regex-based redaction rule: finds matches, generates aliases, collects events.
    fn apply_simple_rule<F>(
        &self,
        namespace: &str,
        store: &MappingStore,
        output: &mut String,
        events: &mut Vec<RewriteEvent>,
        category: RewriteCategory,
        regex: &Regex,
        alias: F,
    ) where
        F: Fn(&str, &str) -> String,
    {
        if !self.config.enabled(category) {
            return;
        }
        let current = output.clone();
        let mut changed = false;
        let next = regex.replace_all(&current, |caps: &Captures<'_>| {
            let matched = capture_value(caps);
            if should_skip_redaction(category, matched) {
                return caps.get(0).unwrap().as_str().to_string();
            }
            if is_generated_alias(matched) {
                return caps.get(0).unwrap().as_str().to_string();
            }
            let redacted = store.get_or_insert(namespace, category, matched, || {
                let suffix = random_suffix();
                alias(&suffix, matched)
            });
            if matched != redacted {
                changed = true;
                events.push(RewriteEvent {
                    direction: RewriteEventDirection::OutboundRedact,
                    category,
                    original: matched.to_string(),
                    redacted: redacted.clone(),
                });
            }
            replace_capture(caps, &redacted)
        });
        if changed {
            *output = next.into_owned();
        }
    }

    /// Detects and redacts street addresses in text using the address_detection module.
    fn apply_addresses(
        &self,
        namespace: &str,
        store: &MappingStore,
        output: &mut String,
        events: &mut Vec<RewriteEvent>,
    ) {
        let current = output.clone();
        let matches = address_detection::detect_addresses(&current);
        if matches.is_empty() {
            return;
        }

        let mut next = String::with_capacity(current.len());
        let mut last_copied = 0;
        let mut changed = false;

        for matched in matches {
            let original = matched.text;
            if matched.start < last_copied || is_generated_alias(&original) {
                continue;
            }

            let redacted =
                store.get_or_insert(namespace, RewriteCategory::Address, &original, || {
                    format!("address-{}", random_suffix())
                });

            if original == redacted {
                continue;
            }

            next.push_str(&current[last_copied..matched.start]);
            next.push_str(&redacted);
            last_copied = matched.end;
            changed = true;
            events.push(RewriteEvent {
                direction: RewriteEventDirection::OutboundRedact,
                category: RewriteCategory::Address,
                original,
                redacted,
            });
        }

        if changed {
            next.push_str(&current[last_copied..]);
            *output = next;
        }
    }

    /// Redacts blacklisted words/phrases found in the text.
    fn apply_blacklist(
        &self,
        namespace: &str,
        store: &MappingStore,
        output: &mut String,
        events: &mut Vec<RewriteEvent>,
    ) {
        let Some(re) = self.blacklist_regex.as_ref() else {
            return;
        };
        let current = output.clone();
        let mut changed = false;
        let next = re.replace_all(&current, |caps: &regex::Captures<'_>| {
            let matched = caps.get(0).unwrap().as_str();
            let redacted =
                store.get_or_insert(namespace, RewriteCategory::Blacklist, matched, || {
                    format!("blacklist-{}", random_suffix())
                });
            if matched != redacted {
                changed = true;
                events.push(RewriteEvent {
                    direction: RewriteEventDirection::OutboundRedact,
                    category: RewriteCategory::Blacklist,
                    original: matched.to_string(),
                    redacted: redacted.clone(),
                });
            }
            redacted
        });
        if changed {
            *output = next.into_owned();
        }
    }
}

/// Parses a newline-separated static string into a HashSet, skipping blanks and multi-word entries.
pub(crate) fn load_word_set(raw: &'static str) -> HashSet<&'static str> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.contains(char::is_whitespace))
        .collect()
}

fn build_blacklist_regex(blacklist: &[String]) -> Option<Regex> {
    if blacklist.is_empty() {
        return None;
    }
    let pattern = blacklist
        .iter()
        .map(|word| regex::escape(word))
        .collect::<Vec<_>>()
        .join("|");
    Regex::new(&pattern).ok()
}

/// Extracts the captured group (group 1, 2, or the full match) from a regex capture.
fn capture_value<'a>(caps: &'a Captures<'_>) -> &'a str {
    caps.get(1)
        .or_else(|| caps.get(2))
        .or_else(|| caps.get(0))
        .map(|m| m.as_str())
        .unwrap_or_default()
}

/// Replaces the captured portion within the full regex match (keeps non-captured prefix/suffix).
fn replace_capture(caps: &Captures<'_>, replacement: &str) -> String {
    if caps.len() <= 1 {
        return replacement.to_string();
    }
    let full = caps.get(0).unwrap().as_str();
    let captured = capture_value(caps);
    full.replacen(captured, replacement, 1)
}

/// Returns true if redaction should be skipped for this match (allowlisted domains, invalid IPs).
fn should_skip_redaction(category: RewriteCategory, matched: &str) -> bool {
    match category {
        RewriteCategory::Url => url_host_is_allowlisted(matched),
        RewriteCategory::Domain => domain_is_allowlisted(matched),
        RewriteCategory::Ip => matched.contains(':') && matched.parse::<Ipv6Addr>().is_err(),
        RewriteCategory::PhoneNumber => !looks_like_phone_number(matched),
        RewriteCategory::CreditCardNumber => !looks_like_credit_card_number(matched),
        RewriteCategory::SocialSecurityNumber => !looks_like_social_security_number(matched),
        _ => false,
    }
}

/// Returns true if the URL's host domain is in the allowlist.
fn url_host_is_allowlisted(matched: &str) -> bool {
    Url::parse(matched)
        .ok()
        .and_then(|url| url.host_str().map(domain_is_allowlisted))
        .unwrap_or(false)
}

/// Returns true if the domain or its suffix matches an entry in DOMAIN_ALLOWLIST.
fn domain_is_allowlisted(domain: &str) -> bool {
    let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
    DOMAIN_ALLOWLIST.iter().any(|allowed| {
        normalized == *allowed
            || normalized
                .strip_suffix(allowed)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn looks_like_phone_number(matched: &str) -> bool {
    let digits = digits_only(matched);
    (10..=15).contains(&digits.len())
        && matched
            .chars()
            .any(|ch| matches!(ch, '+' | '(' | ')' | ' ' | '-' | '.'))
}

fn looks_like_credit_card_number(matched: &str) -> bool {
    let digits = digits_only(matched);
    (13..=19).contains(&digits.len())
        && (passes_luhn(&digits) || looks_like_grouped_card_number(matched, &digits))
}

fn looks_like_social_security_number(matched: &str) -> bool {
    let digits = digits_only(matched);
    if digits.len() != 9 {
        return false;
    }

    let area = &digits[0..3];
    let group = &digits[3..5];
    let serial = &digits[5..9];

    area != "000" && area != "666" && !area.starts_with('9') && group != "00" && serial != "0000"
}

fn digits_only(matched: &str) -> String {
    matched.chars().filter(|ch| ch.is_ascii_digit()).collect()
}

fn looks_like_grouped_card_number(matched: &str, digits: &str) -> bool {
    if digits.len() != 16 {
        return false;
    }

    let groups = matched
        .split([' ', '-'])
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();

    groups.len() == 4
        && groups
            .iter()
            .all(|group| group.len() == 4 && group.chars().all(|ch| ch.is_ascii_digit()))
}

fn passes_luhn(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;

    for ch in digits.chars().rev() {
        let Some(mut value) = ch.to_digit(10) else {
            return false;
        };
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
        double = !double;
    }

    sum.is_multiple_of(10)
}
