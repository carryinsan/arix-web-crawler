use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

#[derive(Clone)]
struct CacheEntry<V> {
    value: V,
    inserted_at: Instant,
    last_access: Instant,
    ttl: Duration,
}

/// Bounded in-memory TTL + LRU cache to eliminate redundant network fetches,
/// conserving bandwidth and device battery.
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
        // Expired: evict lazily
        self.inner.write().remove(key);
        None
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
            // First sweep expired entries
            guard.retain(|_, e| now.duration_since(e.inserted_at) <= e.ttl);
            // If still over capacity, evict least-recently-used entry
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
