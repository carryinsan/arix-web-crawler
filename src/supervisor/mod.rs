use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rusqlite::{params, Connection};
use serde::Serialize;
use tokio::sync::Notify;

use crate::config::{
    AIMD_ADDITIVE_STEP, AIMD_INITIAL_PERMITS, AIMD_MAX_PERMITS, AIMD_MIN_PERMITS,
    CB_FAILURE_THRESHOLD, CB_MIN_SAMPLES, CB_OPEN_SECS, CB_WINDOW_SECS, EWMA_ALPHA,
};
use crate::net::{FetchTier, ProxyTier};

const MAX_BREAKER_BUCKETS: usize = 4096;
const MAX_DOMAIN_BUCKETS: usize = 4096;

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

/// Canonical per-(domain, tier, proxy_tier) circuit breaker key.
pub fn tier_breaker_key(domain: &str, tier: FetchTier, proxy_tier: ProxyTier) -> String {
    format!(
        "dom:{}:{}:{}",
        domain.to_ascii_lowercase(),
        tier.as_str(),
        proxy_tier.as_str()
    )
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

/// Per-Provider & Per-(Domain, Tier, ProxyTier) 3-State Circuit Breaker
/// (Closed -> Open -> HalfOpen) with bounded memory capacity (max 4,096 buckets).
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
                // Keep original opened_at so stale in-flight failures don't extend the open window
            }
        }
    }

    pub fn state_of(&self, key: &str) -> BreakerState {
        let map = self.buckets.lock();
        let Some(b) = map.get(&key.to_ascii_lowercase()) else {
            return BreakerState::Closed;
        };
        if b.state == BreakerState::Open {
            if let Some(opened) = b.opened_at {
                if Instant::now().duration_since(opened) >= self.open_duration {
                    return BreakerState::HalfOpen;
                }
            }
        }
        b.state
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

/// Per-domain token bucket rate limiter with Retry-After backoff support.
#[derive(Debug)]
struct DomainBucketState {
    tokens: f64,
    last_refill: Instant,
    backoff_until: Option<Instant>,
    last_touched: Instant,
}

pub struct DomainRateLimiter {
    buckets: Mutex<HashMap<String, DomainBucketState>>,
    rps: f64,
    burst: f64,
}

impl DomainRateLimiter {
    pub fn from_env() -> Self {
        let rps = std::env::var("ARIX_DOMAIN_RPS")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|v| *v > 0.0 && *v <= 100.0)
            .unwrap_or(6.0);
        let burst = (rps * 2.0).clamp(4.0, 40.0);
        Self {
            buckets: Mutex::new(HashMap::new()),
            rps,
            burst,
        }
    }

    /// Returns `Duration::ZERO` if allowed immediately, otherwise the wait duration
    /// (capped to `max_wait` so callers never stall indefinitely).
    pub fn check_and_consume(&self, domain: &str, max_wait: Duration) -> Duration {
        let key = domain.to_ascii_lowercase();
        let now = Instant::now();
        let mut map = self.buckets.lock();
        if !map.contains_key(&key) && map.len() >= MAX_DOMAIN_BUCKETS {
            if let Some(evict) = map
                .iter()
                .min_by_key(|(_, b)| b.last_touched)
                .map(|(k, _)| k.clone())
            {
                map.remove(&evict);
            }
        }
        let b = map.entry(key).or_insert_with(|| DomainBucketState {
            tokens: self.burst,
            last_refill: now,
            backoff_until: None,
            last_touched: now,
        });
        b.last_touched = now;

        if let Some(until) = b.backoff_until {
            if now < until {
                return until.duration_since(now).min(max_wait);
            }
            b.backoff_until = None;
        }

        let elapsed = now.duration_since(b.last_refill).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.rps).min(self.burst);
        b.last_refill = now;

        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Duration::ZERO
        } else {
            let need = (1.0 - b.tokens) / self.rps;
            b.tokens = (b.tokens - 1.0).max(-(self.rps * max_wait.as_secs_f64()));
            Duration::from_secs_f64(need).min(max_wait)
        }
    }

    /// Records a `Retry-After` or 429 cooldown for `domain`.
    pub fn penalize(&self, domain: &str, secs: u64) {
        let key = domain.to_ascii_lowercase();
        let now = Instant::now();
        let wait = Duration::from_secs(secs.clamp(1, 60));
        let mut map = self.buckets.lock();
        if !map.contains_key(&key) && map.len() >= MAX_DOMAIN_BUCKETS {
            if let Some(evict) = map
                .iter()
                .min_by_key(|(_, b)| b.last_touched)
                .map(|(k, _)| k.clone())
            {
                map.remove(&evict);
            }
        }
        let b = map.entry(key).or_insert_with(|| DomainBucketState {
            tokens: 0.0,
            last_refill: now,
            backoff_until: Some(now + wait),
            last_touched: now,
        });
        b.tokens = 0.0;
        b.backoff_until = Some(now + wait);
        b.last_touched = now;
    }
}

/// Persistent + in-memory domain routing profile: auto-promotes domains that fail
/// Tier 1 FastHttp to Tier 2 StealthHttp / Tier 3 BrowserSidecar and tags
/// `needs_residential` in SQLite so repeat calls skip blocked datacenter IPs.
#[derive(Debug, Clone, Serialize)]
pub struct DomainRoutingProfile {
    pub domain: String,
    pub preferred_tier: FetchTier,
    pub needs_residential: bool,
    pub block_count: u64,
    pub success_count: u64,
}

pub struct DomainEscalationPolicy {
    profiles: Mutex<HashMap<String, DomainRoutingProfile>>,
    db: Option<Mutex<Connection>>,
}

impl DomainEscalationPolicy {
    pub fn open(db_path: Option<&Path>) -> Self {
        let mut profiles = HashMap::new();
        let db = db_path.and_then(|p| {
            let conn = Connection::open(p).ok()?;
            let _ = conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA busy_timeout = 3000;
                 CREATE TABLE IF NOT EXISTS domain_routing_profiles (
                     domain TEXT PRIMARY KEY,
                     preferred_tier TEXT NOT NULL,
                     needs_residential INTEGER NOT NULL DEFAULT 0,
                     block_count INTEGER NOT NULL DEFAULT 0,
                     success_count INTEGER NOT NULL DEFAULT 0,
                     updated_at INTEGER NOT NULL
                 );",
            );
            if let Ok(mut stmt) = conn.prepare(
                "SELECT domain, preferred_tier, needs_residential, block_count, success_count
                 FROM domain_routing_profiles LIMIT 2000",
            ) {
                if let Ok(rows) = stmt.query_map([], |row| {
                    let domain: String = row.get(0)?;
                    let tier_str: String = row.get(1)?;
                    let needs_res: i64 = row.get(2)?;
                    let blocks: i64 = row.get(3)?;
                    let ok: i64 = row.get(4)?;
                    let preferred_tier = match tier_str.as_str() {
                        "stealth_http" => FetchTier::StealthHttp,
                        "browser_sidecar" => FetchTier::BrowserSidecar,
                        _ => FetchTier::FastHttp,
                    };
                    Ok(DomainRoutingProfile {
                        domain,
                        preferred_tier,
                        needs_residential: needs_res != 0,
                        block_count: blocks.max(0) as u64,
                        success_count: ok.max(0) as u64,
                    })
                }) {
                    for r in rows.flatten() {
                        profiles.insert(r.domain.clone(), r);
                    }
                }
            }
            Some(Mutex::new(conn))
        });

        Self {
            profiles: Mutex::new(profiles),
            db,
        }
    }

    pub fn in_memory() -> Self {
        Self::open(None)
    }

    pub fn initial_plan(&self, domain: &str, breakers: &CircuitBreakerRegistry) -> (FetchTier, ProxyTier) {
        let key = domain.to_ascii_lowercase();
        let (mut tier, needs_res) = {
            let map = self.profiles.lock();
            map.get(&key)
                .map(|p| (p.preferred_tier, p.needs_residential))
                .unwrap_or((FetchTier::FastHttp, false))
        };

        // Auto-promote if Tier 1 FastHttp circuit breaker is open for this domain
        if tier == FetchTier::FastHttp
            && breakers.state_of(&tier_breaker_key(&key, FetchTier::FastHttp, ProxyTier::Direct))
                == BreakerState::Open
        {
            tier = FetchTier::StealthHttp;
        }

        let proxy_tier = if needs_res {
            ProxyTier::Residential
        } else if tier == FetchTier::StealthHttp {
            ProxyTier::Datacenter
        } else {
            ProxyTier::Direct
        };

        (tier, proxy_tier)
    }

    pub fn record_outcome(
        &self,
        domain: &str,
        tier: FetchTier,
        proxy_tier: ProxyTier,
        blocked: bool,
    ) {
        let key = domain.to_ascii_lowercase();
        let updated = {
            let mut map = self.profiles.lock();
            if !map.contains_key(&key) && map.len() >= MAX_DOMAIN_BUCKETS {
                if let Some(evict) = map.keys().next().cloned() {
                    map.remove(&evict);
                }
            }
            let entry = map
                .entry(key.clone())
                .or_insert_with(|| DomainRoutingProfile {
                    domain: key.clone(),
                    preferred_tier: FetchTier::FastHttp,
                    needs_residential: false,
                    block_count: 0,
                    success_count: 0,
                });

            if blocked {
                entry.block_count += 1;
                match tier {
                    FetchTier::FastHttp => {
                        if entry.block_count >= 2 {
                            entry.preferred_tier = FetchTier::StealthHttp;
                        }
                    }
                    FetchTier::StealthHttp => {
                        if proxy_tier == ProxyTier::Datacenter {
                            entry.needs_residential = true;
                        }
                        if entry.block_count >= 4 {
                            entry.preferred_tier = FetchTier::BrowserSidecar;
                        }
                    }
                    FetchTier::BrowserSidecar => {
                        entry.needs_residential = true;
                    }
                }
            } else {
                entry.success_count += 1;
                if tier == FetchTier::FastHttp && entry.success_count > entry.block_count + 3 {
                    entry.preferred_tier = FetchTier::FastHttp;
                }
            }
            entry.clone()
        };

        if let Some(ref db_lock) = self.db {
            if let Some(conn) = db_lock.try_lock() {
                let now_ts = chrono::Utc::now().timestamp();
                let _ = conn.execute(
                    "INSERT INTO domain_routing_profiles
                     (domain, preferred_tier, needs_residential, block_count, success_count, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(domain) DO UPDATE SET
                       preferred_tier = excluded.preferred_tier,
                       needs_residential = excluded.needs_residential,
                       block_count = excluded.block_count,
                       success_count = excluded.success_count,
                       updated_at = excluded.updated_at",
                    params![
                        updated.domain,
                        updated.preferred_tier.as_str(),
                        if updated.needs_residential { 1i64 } else { 0i64 },
                        updated.block_count as i64,
                        updated.success_count as i64,
                        now_ts,
                    ],
                );
            }
        }
    }

    pub fn profile_of(&self, domain: &str) -> Option<DomainRoutingProfile> {
        self.profiles.lock().get(&domain.to_ascii_lowercase()).cloned()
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
    pub domain_limiter: DomainRateLimiter,
    pub escalation_policy: DomainEscalationPolicy,
}

impl Supervisor {
    pub fn new() -> Arc<Self> {
        Self::with_db(None)
    }

    pub fn with_db(db_path: Option<&Path>) -> Arc<Self> {
        Arc::new(Self {
            circuit_breakers: CircuitBreakerRegistry::new(),
            hedge_tracker: EwmaHedgeTracker::new(),
            aimd: AimdController::new(),
            domain_limiter: DomainRateLimiter::from_env(),
            escalation_policy: DomainEscalationPolicy::open(db_path),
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
