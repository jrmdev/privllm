// Unix and UNC path redaction: replaces absolute/UNC paths with generated aliases.
use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::config::RewriteCategory;

use super::aliases::is_generated_alias;
use super::{
    MappingStore, RewriteEvent, RewriteEventDirection, alias_unc_path, alias_unix_path,
    random_suffix,
};

pub(crate) static UNIX_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(^|[\s:=])(/[A-Za-z0-9._~+-][A-Za-z0-9._~+\-/]{2,})")
        .expect("valid unix path regex")
});
pub(crate) static UNC_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(^|[\s:=])(\\\\[^\s\\]+\\[^\s\\]+(?:\\[^\s\\]+)*)")
        .expect("valid unc path regex")
});

/// Replaces Unix absolute paths with generated aliases.
pub(crate) fn apply_unix_paths(
    namespace: &str,
    store: &MappingStore,
    output: &mut String,
    events: &mut Vec<RewriteEvent>,
) {
    let current = output.clone();
    let mut changed = false;
    let next = UNIX_PATH_RE.replace_all(&current, |caps: &Captures<'_>| {
        let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        let Some(path) = caps.get(2).map(|m| m.as_str()) else {
            return caps.get(0).unwrap().as_str().to_string();
        };
        if is_generated_alias(path) || path.starts_with("//") {
            return caps.get(0).unwrap().as_str().to_string();
        }
        let redacted = store.get_or_insert(namespace, RewriteCategory::Path, path, || {
            alias_unix_path(path, &random_suffix())
        });
        changed = true;
        events.push(RewriteEvent {
            direction: RewriteEventDirection::OutboundRedact,
            category: RewriteCategory::Path,
            original: path.to_string(),
            redacted: redacted.clone(),
        });
        format!("{prefix}{redacted}")
    });
    if changed {
        *output = next.into_owned();
    }
}

/// Replaces UNC paths (\\host\share\...) with generated aliases.
pub(crate) fn apply_unc_paths(
    namespace: &str,
    store: &MappingStore,
    output: &mut String,
    events: &mut Vec<RewriteEvent>,
) {
    let current = output.clone();
    let mut changed = false;
    let next = UNC_PATH_RE.replace_all(&current, |caps: &Captures<'_>| {
        let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        let Some(path) = caps.get(2).map(|m| m.as_str()) else {
            return caps.get(0).unwrap().as_str().to_string();
        };
        if is_generated_alias(path) {
            return caps.get(0).unwrap().as_str().to_string();
        }
        let redacted = store.get_or_insert(namespace, RewriteCategory::Path, path, || {
            alias_unc_path(path, &random_suffix())
        });
        changed = true;
        events.push(RewriteEvent {
            direction: RewriteEventDirection::OutboundRedact,
            category: RewriteCategory::Path,
            original: path.to_string(),
            redacted: redacted.clone(),
        });
        format!("{prefix}{redacted}")
    });
    if changed {
        *output = next.into_owned();
    }
}
