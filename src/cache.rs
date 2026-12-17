use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

use crate::types::IntentVector;

#[derive(Clone)]
struct CacheEntry<V> {
    value: V,
    inserted_at: Instant,
    last_access: Instant,
    ttl: Duration,
}

/// Stale-While-Revalidate lookup outcome (Pillar 3).
#[derive(Debug, Clone)]
pub enum SwrLookup<V> {
    Fresh(V),
    Stale(V),
    Miss,
}

/// Pillar 3: Intent-tiered query cache TTLs.
/// - Breaking/news queries: 60s
/// - Academic/papers: 7 days
/// - Docs/code: 24 hours
/// - General web: 10 minutes
pub fn intent_ttl_for(intent: &IntentVector) -> Duration {
    if intent.news >= 0.30 {
        Duration::from_secs(60)
    } else if intent.academic >= 0.35 {
        Duration::from_secs(7 * 24 * 3600)
    } else if intent.docs_code >= 0.35 {
        Duration::from_secs(24 * 3600)
    } else {
        Duration::from_secs(600)
    }
}

/// Bounded in-memory TTL + LRU + Stale-While-Revalidate cache to eliminate
/// redundant network fetches, conserving bandwidth and device battery.
pub struct TtlLruCache<V: Clone> {
    max_entries: usize,
    inner: RwLock<HashMap<String, CacheEntry<V>>>,
}

impl<V: Clone> TtlLruCache<V> {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(8),
            inner: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, key: &str) -> Option<V> {
        let now = Instant::now();
        {
            let guard = self.inner.read();
            if let Some(entry) = guard.get(key) {
                if now.duration_since(entry.inserted_at) <= entry.ttl {
                    let val = entry.value.clone();
                    drop(guard);
                    if let Some(e) = self.inner.write().get_mut(key) {
                        e.last_access = now;
                    }
                    return Some(val);
                }
            } else {
                return None;
            }
        }
        self.inner.write().remove(key);
        None
    }

    /// Stale-While-Revalidate lookup: returns `Fresh(v)` within TTL, `Stale(v)` within
    /// `ttl + stale_window` (allowing immediate return while refreshing in background),
    /// or `Miss` beyond `ttl + stale_window`.
    pub fn get_swr(&self, key: &str, stale_window: Duration) -> SwrLookup<V> {
        let now = Instant::now();
        {
            let guard = self.inner.read();
            if let Some(entry) = guard.get(key) {
                let age = now.duration_since(entry.inserted_at);
                if age <= entry.ttl {
                    let val = entry.value.clone();
                    drop(guard);
                    if let Some(e) = self.inner.write().get_mut(key) {
                        e.last_access = now;
                    }
                    return SwrLookup::Fresh(val);
                }
                if age <= entry.ttl.saturating_add(stale_window) {
                    let val = entry.value.clone();
                    drop(guard);
                    if let Some(e) = self.inner.write().get_mut(key) {
                        e.last_access = now;
                    }
                    return SwrLookup::Stale(val);
                }
            } else {
                return SwrLookup::Miss;
            }
        }
        self.inner.write().remove(key);
        SwrLookup::Miss
    }

    pub fn insert(&self, key: String, value: V, ttl: Duration) {
        let now = Instant::now();
        let mut guard = self.inner.write();
        guard.insert(
            key,
            CacheEntry {
                value,
                inserted_at: now,
                last_access: now,
                ttl,
            },
        );
        if guard.len() > self.max_entries {
            guard.retain(|_, e| now.duration_since(e.inserted_at) <= e.ttl.saturating_add(Duration::from_secs(300)));
            while guard.len() > self.max_entries {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, e)| e.last_access)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.inner.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().is_empty()
    }
}
