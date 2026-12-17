use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;

const LATENCY_WINDOW: usize = 512;
const MAX_TRACKED_DOMAINS: usize = 128;

#[derive(Debug, Default)]
struct LatencyRing {
    samples: Mutex<VecDeque<u64>>,
}

impl LatencyRing {
    fn record(&self, ms: u64) {
        let mut q = self.samples.lock();
        if q.len() >= LATENCY_WINDOW {
            q.pop_front();
        }
        q.push_back(ms);
    }

    fn percentiles(&self) -> (u64, u64, u64, usize) {
        let q = self.samples.lock();
        if q.is_empty() {
            return (0, 0, 0, 0);
        }
        let mut sorted: Vec<u64> = q.iter().copied().collect();
        sorted.sort_unstable();
        let n = sorted.len();
        let p = |pct: f64| -> u64 {
            let idx = ((pct * (n.saturating_sub(1)) as f64).round() as usize).min(n - 1);
            sorted[idx]
        };
        (p(0.50), p(0.95), p(0.99), n)
    }
}

fn sanitize_label(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
        .take(80)
        .collect()
}

/// Process-wide Prometheus metrics registry (zero external runtime deps).
pub struct MetricsRegistry {
    search_ms: LatencyRing,
    gatekeeper_ms: LatencyRing,
    extract_ms: LatencyRing,
    rank_ms: LatencyRing,
    compress_ms: LatencyRing,
    crawl_ms: LatencyRing,
    pub ssrf_blocks: AtomicU64,
    pub circuit_breaker_trips: AtomicU64,
    pub captcha_blocks: AtomicU64,
    pub robots_blocks: AtomicU64,
    pub tier0_count: AtomicU64,
    pub tier1_count: AtomicU64,
    pub tier2_count: AtomicU64,
    pub tier3_count: AtomicU64,
    pub local_index_hits: AtomicU64,
    pub total_requests: AtomicU64,
    pub total_tokens_saved: AtomicU64,
    // Enterprise Pillar 2, 4, 8 metrics
    pub prompt_injections_stripped: AtomicU64,
    pub pii_redactions: AtomicU64,
    pub map_requests: AtomicU64,
    pub crawl_jobs_active: AtomicU64,
    pub webhooks_delivered_ok: AtomicU64,
    pub webhooks_delivered_failed: AtomicU64,
    pub rate_limit_blocks: AtomicU64,
    escalations: Mutex<HashMap<(String, String), u64>>,
    domain_outcomes: Mutex<HashMap<String, (u64, u64)>>, // (total, blocked)
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            search_ms: LatencyRing::default(),
            gatekeeper_ms: LatencyRing::default(),
            extract_ms: LatencyRing::default(),
            rank_ms: LatencyRing::default(),
            compress_ms: LatencyRing::default(),
            crawl_ms: LatencyRing::default(),
            ssrf_blocks: AtomicU64::new(0),
            circuit_breaker_trips: AtomicU64::new(0),
            captcha_blocks: AtomicU64::new(0),
            robots_blocks: AtomicU64::new(0),
            tier0_count: AtomicU64::new(0),
            tier1_count: AtomicU64::new(0),
            tier2_count: AtomicU64::new(0),
            tier3_count: AtomicU64::new(0),
            local_index_hits: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            total_tokens_saved: AtomicU64::new(0),
            prompt_injections_stripped: AtomicU64::new(0),
            pii_redactions: AtomicU64::new(0),
            map_requests: AtomicU64::new(0),
            crawl_jobs_active: AtomicU64::new(0),
            webhooks_delivered_ok: AtomicU64::new(0),
            webhooks_delivered_failed: AtomicU64::new(0),
            rate_limit_blocks: AtomicU64::new(0),
            escalations: Mutex::new(HashMap::new()),
            domain_outcomes: Mutex::new(HashMap::new()),
        }
    }

    pub fn record_search_ms(&self, ms: u128) {
        self.search_ms.record(ms as u64);
    }

    pub fn record_gatekeeper_ms(&self, ms: u128) {
        self.gatekeeper_ms.record(ms as u64);
    }

    pub fn record_extract_ms(&self, ms: u128) {
        self.extract_ms.record(ms as u64);
    }

    pub fn record_rank_ms(&self, ms: u128) {
        self.rank_ms.record(ms as u64);
    }

    pub fn record_compress_ms(&self, ms: u128) {
        self.compress_ms.record(ms as u64);
    }

    pub fn record_crawl_ms(&self, ms: u128) {
        self.crawl_ms.record(ms as u64);
    }

    pub fn record_fetch_escalation(&self, tier: &str, reason: &str) {
        let mut map = self.escalations.lock();
        if map.len() < 128 {
            *map.entry((sanitize_label(tier), sanitize_label(reason)))
                .or_insert(0) += 1;
        }
    }

    pub fn record_domain_outcome(&self, domain: &str, blocked: bool) {
        let key = sanitize_label(&domain.to_ascii_lowercase());
        if key.is_empty() {
            return;
        }
        let mut map = self.domain_outcomes.lock();
        if !map.contains_key(&key) && map.len() >= MAX_TRACKED_DOMAINS {
            return;
        }
        let entry = map.entry(key).or_insert((0, 0));
        entry.0 += 1;
        if blocked {
            entry.1 += 1;
        }
    }

    pub fn record_compression_tier(&self, tier: &str, saved_tokens: usize) {
        match tier {
            t if t.starts_with("tier0") => {
                self.tier0_count.fetch_add(1, Ordering::Relaxed);
            }
            t if t.starts_with("tier1") => {
                self.tier1_count.fetch_add(1, Ordering::Relaxed);
            }
            t if t.starts_with("tier2") => {
                self.tier2_count.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.tier3_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        if saved_tokens > 0 {
            self.total_tokens_saved
                .fetch_add(saved_tokens as u64, Ordering::Relaxed);
        }
    }

    pub fn render_prometheus(&self, aimd_permits: usize, in_flight: usize, indexed_docs: usize) -> String {
        let mut out = String::with_capacity(4096);
        out.push_str("# HELP arix_stage_latency_ms Per-stage latency percentiles in milliseconds\n");
        out.push_str("# TYPE arix_stage_latency_ms gauge\n");
        for (stage, ring) in [
            ("search", &self.search_ms),
            ("gatekeeper", &self.gatekeeper_ms),
            ("extract", &self.extract_ms),
            ("rank", &self.rank_ms),
            ("compress", &self.compress_ms),
            ("crawl", &self.crawl_ms),
        ] {
            let (p50, p95, p99, count) = ring.percentiles();
            out.push_str(&format!(
                "arix_stage_latency_ms{{stage=\"{stage}\",quantile=\"0.50\"}} {p50}\n"
            ));
            out.push_str(&format!(
                "arix_stage_latency_ms{{stage=\"{stage}\",quantile=\"0.95\"}} {p95}\n"
            ));
            out.push_str(&format!(
                "arix_stage_latency_ms{{stage=\"{stage}\",quantile=\"0.99\"}} {p99}\n"
            ));
            out.push_str(&format!(
                "arix_stage_samples_total{{stage=\"{stage}\"}} {count}\n"
            ));
        }

        let t0 = self.tier0_count.load(Ordering::Relaxed);
        let t1 = self.tier1_count.load(Ordering::Relaxed);
        let t2 = self.tier2_count.load(Ordering::Relaxed);
        let t3 = self.tier3_count.load(Ordering::Relaxed);
        let t_all = (t0 + t1 + t2 + t3).max(1) as f64;

        out.push_str("# HELP arix_db_tlgc_tier_total Compression executions by tier\n");
        out.push_str("# TYPE arix_db_tlgc_tier_total counter\n");
        out.push_str(&format!("arix_db_tlgc_tier_total{{tier=\"tier0\"}} {t0}\n"));
        out.push_str(&format!("arix_db_tlgc_tier_total{{tier=\"tier1\"}} {t1}\n"));
        out.push_str(&format!("arix_db_tlgc_tier_total{{tier=\"tier2\"}} {t2}\n"));
        out.push_str(&format!("arix_db_tlgc_tier_total{{tier=\"tier3\"}} {t3}\n"));

        out.push_str("# HELP arix_db_tlgc_tier_ratio Compression tier share ratio\n");
        out.push_str("# TYPE arix_db_tlgc_tier_ratio gauge\n");
        out.push_str(&format!("arix_db_tlgc_tier_ratio{{tier=\"tier0\"}} {:.4}\n", t0 as f64 / t_all));
        out.push_str(&format!("arix_db_tlgc_tier_ratio{{tier=\"tier1\"}} {:.4}\n", t1 as f64 / t_all));
        out.push_str(&format!("arix_db_tlgc_tier_ratio{{tier=\"tier2\"}} {:.4}\n", t2 as f64 / t_all));
        out.push_str(&format!("arix_db_tlgc_tier_ratio{{tier=\"tier3\"}} {:.4}\n", t3 as f64 / t_all));

        out.push_str("# HELP arix_fetch_escalation_total Fetch ladder escalations by target tier and reason\n");
        out.push_str("# TYPE arix_fetch_escalation_total counter\n");
        for ((tier, reason), count) in self.escalations.lock().iter() {
            out.push_str(&format!(
                "arix_fetch_escalation_total{{tier=\"{tier}\",reason=\"{reason}\"}} {count}\n"
            ));
        }

        out.push_str("# HELP arix_block_rate Per-domain HTTP/challenge block ratio\n");
        out.push_str("# TYPE arix_block_rate gauge\n");
        for (domain, (total, blocked)) in self.domain_outcomes.lock().iter() {
            if *total > 0 {
                let rate = *blocked as f64 / *total as f64;
                out.push_str(&format!("arix_block_rate{{domain=\"{domain}\"}} {rate:.4}\n"));
            }
        }


        out.push_str(&format!(
            "arix_ssrf_blocks_total {}\n",
            self.ssrf_blocks.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_circuit_breaker_trips_total {}\n",
            self.circuit_breaker_trips.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_captcha_blocks_total {}\n",
            self.captcha_blocks.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_robots_blocks_total {}\n",
            self.robots_blocks.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_prompt_injection_stripped_total {}\n",
            self.prompt_injections_stripped.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_pii_redacted_total {}\n",
            self.pii_redactions.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_rate_limit_blocks_total {}\n",
            self.rate_limit_blocks.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_map_requests_total {}\n",
            self.map_requests.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE arix_crawl_jobs_active gauge\n");
        out.push_str(&format!(
            "arix_crawl_jobs_active {}\n",
            self.crawl_jobs_active.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_webhooks_delivered_total{{status=\"ok\"}} {}\n",
            self.webhooks_delivered_ok.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_webhooks_delivered_total{{status=\"failed\"}} {}\n",
            self.webhooks_delivered_failed.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_local_index_hits_total {}\n",
            self.local_index_hits.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_requests_total {}\n",
            self.total_requests.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "arix_tokens_saved_total {}\n",
            self.total_tokens_saved.load(Ordering::Relaxed)
        ));
        out.push_str(&format!("arix_aimd_permits {aimd_permits}\n"));
        out.push_str(&format!("arix_in_flight {in_flight}\n"));
        out.push_str(&format!("arix_local_index_docs {indexed_docs}\n"));
        out
    }
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}
