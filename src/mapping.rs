// Bidirectional mapping store: associates original values with redacted aliases
// per namespace, with TTL-based expiration and background cleanup.
use std::{
    cmp::Reverse,
    sync::Arc,
    time::{Duration, Instant},
};

use dashmap::DashMap;

use crate::config::RewriteCategory;

#[derive(Clone)]
pub struct MappingStore {
    inner: Arc<MappingInner>,
}

struct MappingInner {
    ttl: Duration,
    original_to_redacted: DashMap<MappingKey, MappingEntry>,
    redacted_to_original: DashMap<MappingKey, MappingEntry>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct MappingKey {
    namespace: String,
    value: String,
}

#[derive(Debug, Clone)]
struct MappingEntry {
    value: String,
    category: RewriteCategory,
    expires_at: Instant,
}

impl MappingStore {
    /// Creates an empty bidirectional mapping with the given TTL.
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Arc::new(MappingInner {
                ttl,
                original_to_redacted: DashMap::new(),
                redacted_to_original: DashMap::new(),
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

    /// Returns the redacted alias for an original value, creating one if absent (with collision avoidance).
    pub fn get_or_insert<F>(
        &self,
        namespace: &str,
        category: RewriteCategory,
        original: &str,
        generator: F,
    ) -> String
    where
        F: FnOnce() -> String,
    {
        let key = MappingKey::new(namespace, original);
        if let Some(entry) = self.inner.original_to_redacted.get(&key)
            && entry.expires_at > Instant::now()
        {
            return entry.value.clone();
        }

        let mut redacted = generator();
        while self.restore(namespace, &redacted).is_some() && redacted != original {
            redacted.push('x');
        }
        let expires_at = Instant::now() + self.inner.ttl;
        self.inner.original_to_redacted.insert(
            key,
            MappingEntry {
                value: redacted.clone(),
                category,
                expires_at,
            },
        );
        self.inner.redacted_to_original.insert(
            MappingKey::new(namespace, &redacted),
            MappingEntry {
                value: original.to_string(),
                category,
                expires_at,
            },
        );
        redacted
    }

    /// Looks up the original value for a given redacted alias.
    pub fn restore(&self, namespace: &str, redacted: &str) -> Option<String> {
        self.inner
            .redacted_to_original
            .get(&MappingKey::new(namespace, redacted))
            .and_then(|entry| {
                if entry.expires_at > Instant::now() {
                    Some(entry.value.clone())
                } else {
                    None
                }
            })
    }

    /// Replaces all known redacted aliases in a string with their originals, returning events.
    pub fn restore_all(
        &self,
        namespace: &str,
        input: &str,
    ) -> (String, Vec<(RewriteCategory, String, String)>) {
        let mut output = input.to_string();
        let mut events = Vec::new();
        let mut entries = self
            .inner
            .redacted_to_original
            .iter()
            .filter(|entry| entry.key().namespace == namespace && entry.expires_at > Instant::now())
            .map(|entry| {
                (
                    entry.key().value.clone(),
                    entry.value().value.clone(),
                    entry.value().category,
                )
            })
            .collect::<Vec<_>>();
        entries.sort_by_key(|entry| Reverse(entry.0.len()));

        for (redacted, original, category) in entries {
            if output.contains(&redacted) {
                output = output.replace(&redacted, &original);
                events.push((category, redacted, original));
            }
        }

        (output, events)
    }

    /// Removes expired entries from both maps.
    pub fn cleanup_expired(&self) {
        let now = Instant::now();
        self.inner
            .original_to_redacted
            .retain(|_, entry| entry.expires_at > now);
        self.inner
            .redacted_to_original
            .retain(|_, entry| entry.expires_at > now);
    }
}

impl MappingKey {
    fn new(namespace: &str, value: &str) -> Self {
        Self {
            namespace: namespace.to_string(),
            value: value.to_string(),
        }
    }
}
