use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::Notify;

use crate::config::{
    AIMD_ADDITIVE_STEP, AIMD_INITIAL_PERMITS, AIMD_MAX_PERMITS, AIMD_MIN_PERMITS,
    CB_FAILURE_THRESHOLD, CB_MIN_SAMPLES, CB_OPEN_SECS, CB_WINDOW_SECS, EWMA_ALPHA,
};

const MAX_BREAKER_BUCKETS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug)]
struct BreakerBucket {
    state: BreakerState,
    window: VecDeque<(Instant, bool)>,
    opened_at: Option<Instant>,
    last_touched: Instant,
    half_open_probe_in_flight: bool,
}

impl BreakerBucket {
    fn new(now: Instant) -> Self {
        Self {
            state: BreakerState::Closed,
            window: VecDeque::with_capacity(32),
            opened_at: None,
            last_touched: now,
            half_open_probe_in_flight: false,
        }
    }

    fn prune(&mut self, now: Instant) {
        let cutoff = Duration::from_secs(CB_WINDOW_SECS);
        while let Some((ts, _)) = self.window.front() {
            if now.duration_since(*ts) > cutoff {
                self.window.pop_front();
            } else {
                break;
            }
        }
    }
}

/// RAII guard for Half-Open probe slots. If dropped without calling `record_success`
/// or `record_failure` (e.g. task aborted on deadline or non-retryable 4xx),
/// automatically clears `half_open_probe_in_flight` to prevent permanent deadlock.
pub struct ProbeGuard<'a> {
    registry: &'a CircuitBreakerRegistry,
    key: String,
    resolved: bool,
}

impl<'a> ProbeGuard<'a> {
    pub fn mark_success(mut self) {
        self.resolved = true;
        self.registry.record_success(&self.key);
    }

    pub fn mark_failure(mut self) {
        self.resolved = true;
        self.registry.record_failure(&self.key);
    }
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if !self.resolved {
            self.registry.release_half_open_probe(&self.key);
        }
    }
}

/// Per-Provider & Per-Domain 3-State Circuit Breaker (Closed -> Open -> HalfOpen)
/// with bounded memory capacity (max 4,096 buckets).
pub struct CircuitBreakerRegistry {
    buckets: Mutex<HashMap<String, BreakerBucket>>,
    open_duration: Duration,
}

impl CircuitBreakerRegistry {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            open_duration: Duration::from_secs(CB_OPEN_SECS),
        }
    }

    pub fn with_open_duration(open_duration: Duration) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            open_duration,
        }
    }

    fn get_or_insert_bucket<'a>(
        map: &'a mut HashMap<String, BreakerBucket>,
        key: &str,
        now: Instant,
    ) -> &'a mut BreakerBucket {
        let k = key.to_ascii_lowercase();
        if !map.contains_key(&k) && map.len() >= MAX_BREAKER_BUCKETS {
            let evict_k = map
                .iter()
                .filter(|(_, b)| b.state == BreakerState::Closed)
                .min_by_key(|(_, b)| b.last_touched)
                .or_else(|| map.iter().min_by_key(|(_, b)| b.last_touched))
                .map(|(ek, _)| ek.clone());
            if let Some(ek) = evict_k {
                map.remove(&ek);
            }
        }
        let bucket = map.entry(k).or_insert_with(|| BreakerBucket::new(now));
        bucket.last_touched = now;
        bucket
    }

    /// Attempts to acquire permission for `key`, returning `Some(ProbeGuard)` if allowed.
    pub fn try_acquire(&self, key: &str) -> Option<ProbeGuard<'_>> {
        let k = key.to_ascii_lowercase();
        let now = Instant::now();
        let mut map = self.buckets.lock();
        let bucket = Self::get_or_insert_bucket(&mut map, &k, now);

        let allowed = match bucket.state {
            BreakerState::Closed => true,
            BreakerState::Open => {
                if let Some(opened) = bucket.opened_at {
                    if now.duration_since(opened) >= self.open_duration {
                        bucket.state = BreakerState::HalfOpen;
                        bucket.half_open_probe_in_flight = true;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            BreakerState::HalfOpen => {
                if !bucket.half_open_probe_in_flight {
                    bucket.half_open_probe_in_flight = true;
                    true
                } else {
                    false
                }
            }
        };

        if allowed {
            Some(ProbeGuard {
                registry: self,
                key: k,
                resolved: false,
            })
        } else {
            None
        }
    }

    pub fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock();
        let bucket = Self::get_or_insert_bucket(&mut map, key, now);

        match bucket.state {
            BreakerState::Closed => true,
            BreakerState::Open => {
                if let Some(opened) = bucket.opened_at {
                    if now.duration_since(opened) >= self.open_duration {
                        bucket.state = BreakerState::HalfOpen;
                        bucket.half_open_probe_in_flight = true;
                        return true;
                    }
                }
                false
            }
            BreakerState::HalfOpen => {
                if !bucket.half_open_probe_in_flight {
                    bucket.half_open_probe_in_flight = true;
                    true
                } else {
                    false
                }
            }
        }
    }

    fn release_half_open_probe(&self, key: &str) {
        let mut map = self.buckets.lock();
        if let Some(bucket) = map.get_mut(&key.to_ascii_lowercase()) {
            bucket.half_open_probe_in_flight = false;
        }
    }

    pub fn record_success(&self, key: &str) {
        let now = Instant::now();
        let mut map = self.buckets.lock();
        let bucket = Self::get_or_insert_bucket(&mut map, key, now);
        bucket.prune(now);

        match bucket.state {
            BreakerState::HalfOpen => {
                bucket.state = BreakerState::Closed;
                bucket.opened_at = None;
                bucket.half_open_probe_in_flight = false;
                bucket.window.clear();
                bucket.window.push_back((now, true));
            }
            _ => {
                bucket.window.push_back((now, true));
            }
        }
    }

    pub fn record_failure(&self, key: &str) {
        let now = Instant::now();
        let mut map = self.buckets.lock();
        let bucket = Self::get_or_insert_bucket(&mut map, key, now);
        bucket.prune(now);

        match bucket.state {
            BreakerState::HalfOpen => {
                bucket.state = BreakerState::Open;
                bucket.opened_at = Some(now);
                bucket.half_open_probe_in_flight = false;
            }
            BreakerState::Closed => {
                bucket.window.push_back((now, false));
                if bucket.window.len() >= CB_MIN_SAMPLES {
                    let failures = bucket.window.iter().filter(|(_, ok)| !*ok).count();
                    let rate = failures as f64 / bucket.window.len() as f64;
                    if rate > CB_FAILURE_THRESHOLD {
                        bucket.state = BreakerState::Open;
                        bucket.opened_at = Some(now);
                    }
                }
            }
            BreakerState::Open => {
                bucket.opened_at = Some(now);
            }
        }
    }

    pub fn state_of(&self, key: &str) -> BreakerState {
        let map = self.buckets.lock();
        map.get(&key.to_ascii_lowercase())
            .map(|b| b.state)
            .unwrap_or(BreakerState::Closed)
    }

    pub fn snapshot(&self) -> HashMap<String, BreakerState> {
        let map = self.buckets.lock();
        map.iter().map(|(k, v)| (k.clone(), v.state)).collect()
    }
}

impl Default for CircuitBreakerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

struct LatencyStats {
    ewma_ms: f64,
    samples: VecDeque<f64>,
}

pub struct EwmaHedgeTracker {
    providers: Mutex<HashMap<String, LatencyStats>>,
}

impl EwmaHedgeTracker {
    pub fn new() -> Self {
        Self {
            providers: Mutex::new(HashMap::new()),
        }
    }

    pub fn record_latency(&self, provider: &str, latency_ms: f64) {
        let mut map = self.providers.lock();
        let entry = map
            .entry(provider.to_string())
            .or_insert_with(|| LatencyStats {
                ewma_ms: latency_ms,
                samples: VecDeque::with_capacity(64),
            });
        entry.ewma_ms = EWMA_ALPHA * latency_ms + (1.0 - EWMA_ALPHA) * entry.ewma_ms;
        if entry.samples.len() >= 64 {
            entry.samples.pop_front();
        }
        entry.samples.push_back(latency_ms);
    }

    pub fn p90_threshold(&self, provider: &str) -> Duration {
        let map = self.providers.lock();
        let Some(stats) = map.get(provider) else {
            return Duration::from_millis(900);
        };
        if stats.samples.len() < 3 {
            return Duration::from_millis((stats.ewma_ms * 1.4).clamp(450.0, 2200.0) as u64);
        }
        let mut sorted: Vec<f64> = stats.samples.iter().copied().collect();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let idx = ((sorted.len() as f64) * 0.90).ceil() as usize;
        let p90 = sorted[idx.saturating_sub(1).min(sorted.len() - 1)];
        let blended = 0.6 * p90 + 0.4 * (stats.ewma_ms * 1.35);
        Duration::from_millis(blended.clamp(350.0, 2400.0) as u64)
    }

    pub fn ewma_snapshot(&self) -> HashMap<String, f64> {
        let map = self.providers.lock();
        map.iter()
            .map(|(k, v)| (k.clone(), (v.ewma_ms * 10.0).round() / 10.0))
            .collect()
    }
}

impl Default for EwmaHedgeTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// AIMD Adaptive Concurrency Controller: dynamically adjusts permit ceiling
/// between 8 and 180 (+4 per clean batch, *0.5 on 429/timeout spikes).
/// Uses `Notified::enable()` BEFORE CAS to guarantee zero lost wakeups.
pub struct AimdController {
    ceiling: AtomicUsize,
    in_flight: AtomicUsize,
    notify: Notify,
}

pub struct AimdPermit {
    controller: Arc<AimdController>,
}

impl Drop for AimdPermit {
    fn drop(&mut self) {
        self.controller.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.controller.notify.notify_one();
    }
}

impl AimdController {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            ceiling: AtomicUsize::new(AIMD_INITIAL_PERMITS),
            in_flight: AtomicUsize::new(0),
            notify: Notify::new(),
        })
    }

    pub fn current_ceiling(&self) -> usize {
        self.ceiling.load(Ordering::Acquire)
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    pub async fn acquire(self: &Arc<Self>) -> AimdPermit {
        loop {
            // Register & enable waiter BEFORE checking/CAS to eliminate lost-wakeup races
            let mut notified = Box::pin(self.notify.notified());
            notified.as_mut().enable();

            let cap = self.ceiling.load(Ordering::Acquire);
            let cur = self.in_flight.load(Ordering::Acquire);
            if cur < cap
                && self
                    .in_flight
                    .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                return AimdPermit {
                    controller: Arc::clone(self),
                };
            }

            notified.await;
        }
    }

    pub fn record_clean_batch(&self) {
        let mut cur = self.ceiling.load(Ordering::Acquire);
        loop {
            let next = (cur + AIMD_ADDITIVE_STEP).min(AIMD_MAX_PERMITS);
            match self
                .ceiling
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.notify.notify_waiters();
    }

    pub fn record_congestion_spike(&self) {
        let mut cur = self.ceiling.load(Ordering::Acquire);
        loop {
            let next = (cur / 2).max(AIMD_MIN_PERMITS);
            match self
                .ceiling
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

pub struct Supervisor {
    pub circuit_breakers: CircuitBreakerRegistry,
    pub hedge_tracker: EwmaHedgeTracker,
    pub aimd: Arc<AimdController>,
}

impl Supervisor {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            circuit_breakers: CircuitBreakerRegistry::new(),
            hedge_tracker: EwmaHedgeTracker::new(),
            aimd: AimdController::new(),
        })
    }
}

pub fn run_isolated_sync<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> T,
{
    catch_unwind(AssertUnwindSafe(f)).map_err(|payload| {
        if let Some(s) = payload.downcast_ref::<&str>() {
            format!("WORKER_PANIC: {s}")
        } else if let Some(s) = payload.downcast_ref::<String>() {
            format!("WORKER_PANIC: {s}")
        } else {
            "WORKER_PANIC: unknown".to_string()
        }
    })
}
