//! Lightweight server-side cost accounting for benchmark/debug builds.
//!
//! Metrics collection is off by default (`TieredConfig::metrics_enabled` /
//! `toloo-server --metrics`). Counters are coarse per-operation increments, not
//! per-byte/per-message; when disabled no counter locks or timestamps run.

use core::fmt;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Aggregated cost counters for one server/storage instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CostCounter {
    pub requests: u64,
    pub errors: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub zstd_compress_bytes: u64,
    pub zstd_decompress_bytes: u64,
    pub envelope_rebuilds: u64,
    pub json_bytes: u64,
    pub hex_bytes: u64,
    pub allocations: u64,
    pub frames: u64,
    pub syscalls: u64,
    pub cpu_ns: u64,
    pub process_cpu_ns: u64,
    pub rss_bytes: u64,
    pub peak_rss_bytes: u64,
}

impl CostCounter {
    pub fn merge(&mut self, other: &Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.errors = self.errors.saturating_add(other.errors);
        self.disk_read_bytes = self.disk_read_bytes.saturating_add(other.disk_read_bytes);
        self.disk_write_bytes = self.disk_write_bytes.saturating_add(other.disk_write_bytes);
        self.net_rx_bytes = self.net_rx_bytes.saturating_add(other.net_rx_bytes);
        self.net_tx_bytes = self.net_tx_bytes.saturating_add(other.net_tx_bytes);
        self.zstd_compress_bytes = self
            .zstd_compress_bytes
            .saturating_add(other.zstd_compress_bytes);
        self.zstd_decompress_bytes = self
            .zstd_decompress_bytes
            .saturating_add(other.zstd_decompress_bytes);
        self.envelope_rebuilds = self
            .envelope_rebuilds
            .saturating_add(other.envelope_rebuilds);
        self.json_bytes = self.json_bytes.saturating_add(other.json_bytes);
        self.hex_bytes = self.hex_bytes.saturating_add(other.hex_bytes);
        self.allocations = self.allocations.saturating_add(other.allocations);
        self.frames = self.frames.saturating_add(other.frames);
        self.syscalls = self.syscalls.saturating_add(other.syscalls);
        self.cpu_ns = self.cpu_ns.saturating_add(other.cpu_ns);
        self.process_cpu_ns = self.process_cpu_ns.saturating_add(other.process_cpu_ns);
        self.rss_bytes = self.rss_bytes.max(other.rss_bytes);
        self.peak_rss_bytes = self.peak_rss_bytes.max(other.peak_rss_bytes);
    }

    /// Sample real process RSS and CPU usage from Linux procfs.
    pub fn sample_process(&mut self) {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            let mut parts = statm.split_whitespace();
            let _size = parts.next();
            if let Some(rss_pages) = parts.next().and_then(|value| value.parse::<u64>().ok()) {
                let page = 4096u64;
                let rss = rss_pages.saturating_mul(page);
                self.rss_bytes = rss;
                self.peak_rss_bytes = self.peak_rss_bytes.max(rss);
            }
        }
        if let Ok(stat) = std::fs::read_to_string("/proc/self/stat") {
            if let Some(rest) = stat.rsplit_once(')').map(|(_, rest)| rest) {
                let fields: Vec<&str> = rest.split_whitespace().collect();
                let ticks_per_sec = 100u64;
                let utime = fields
                    .get(11)
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let stime = fields
                    .get(12)
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                self.process_cpu_ns = utime
                    .saturating_add(stime)
                    .saturating_mul(1_000_000_000 / ticks_per_sec);
            }
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "requests={} errors={} disk_read={} disk_write={} net_rx={} net_tx={} zstd_compress={} zstd_decompress={} envelope_rebuilds={} json={} hex={} allocs={} frames={} syscalls={} cpu_us={} process_cpu_us={} rss_bytes={} peak_rss_bytes={}",
            self.requests,
            self.errors,
            self.disk_read_bytes,
            self.disk_write_bytes,
            self.net_rx_bytes,
            self.net_tx_bytes,
            self.zstd_compress_bytes,
            self.zstd_decompress_bytes,
            self.envelope_rebuilds,
            self.json_bytes,
            self.hex_bytes,
            self.allocations,
            self.frames,
            self.syscalls,
            self.cpu_ns / 1000,
            self.process_cpu_ns / 1000,
            self.rss_bytes,
            self.peak_rss_bytes
        )
    }
}

impl fmt::Display for CostCounter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}

/// Optional enabled metrics collector (cloned cheaply via `Arc`).
#[derive(Debug, Default)]
pub struct Metrics {
    counter: Mutex<CostCounter>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> CostCounter {
        let mut counter = *self
            .counter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        counter.sample_process();
        self.update(|current| {
            current.rss_bytes = counter.rss_bytes;
            current.peak_rss_bytes = current.peak_rss_bytes.max(counter.peak_rss_bytes);
            current.process_cpu_ns = counter.process_cpu_ns;
        });
        self.counter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn reset(&self) {
        *self
            .counter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = CostCounter::default();
    }

    pub fn update(&self, update: impl FnOnce(&mut CostCounter)) {
        let mut counter = self
            .counter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        update(&mut counter);
    }
}

/// Per-operation timer that updates `requests`, `cpu_ns`, and optional errors.
pub struct CostTimer {
    metrics: Option<Arc<Metrics>>,
    started: Option<Instant>,
}

impl CostTimer {
    pub fn start(metrics: Option<&Arc<Metrics>>) -> Self {
        match metrics {
            Some(metrics) => Self {
                metrics: Some(metrics.clone()),
                started: Some(Instant::now()),
            },
            None => Self {
                metrics: None,
                started: None,
            },
        }
    }

    pub fn finish(self, failed: bool) {
        if let (Some(metrics), Some(started)) = (self.metrics, self.started) {
            let nanos = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
            metrics.update(|counter| {
                counter.requests = counter.requests.saturating_add(1);
                counter.cpu_ns = counter.cpu_ns.saturating_add(nanos);
                if failed {
                    counter.errors = counter.errors.saturating_add(1);
                }
            });
        }
    }
}
