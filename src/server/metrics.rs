//! Lock-free sharded server cost accounting for benchmark/debug builds.

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

const METRIC_SHARDS: usize = 8;
static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static SHARD_INDEX: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % METRIC_SHARDS;
}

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

    pub fn sample_process(&mut self) {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            let mut parts = statm.split_whitespace();
            let _size = parts.next();
            if let Some(rss_pages) = parts.next().and_then(|v| v.parse::<u64>().ok()) {
                let rss = rss_pages.saturating_mul(4096);
                self.rss_bytes = rss;
                self.peak_rss_bytes = self.peak_rss_bytes.max(rss);
            }
        }
        if let Ok(stat) = std::fs::read_to_string("/proc/self/stat")
            && let Some((_, rest)) = stat.rsplit_once(')')
        {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            let utime = fields
                .get(11)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let stime = fields
                .get(12)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            self.process_cpu_ns = utime.saturating_add(stime).saturating_mul(10_000_000);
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

#[repr(align(64))]
#[derive(Default)]
struct Shard {
    requests: AtomicU64,
    errors: AtomicU64,
    disk_read: AtomicU64,
    disk_write: AtomicU64,
    net_rx: AtomicU64,
    net_tx: AtomicU64,
    zstd_compress: AtomicU64,
    zstd_decompress: AtomicU64,
    envelope_rebuilds: AtomicU64,
    json: AtomicU64,
    hex: AtomicU64,
    allocs: AtomicU64,
    frames: AtomicU64,
    syscalls: AtomicU64,
    cpu_ns: AtomicU64,
}

impl Shard {
    fn load(&self) -> CostCounter {
        CostCounter {
            requests: self.requests.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            disk_read_bytes: self.disk_read.load(Ordering::Relaxed),
            disk_write_bytes: self.disk_write.load(Ordering::Relaxed),
            net_rx_bytes: self.net_rx.load(Ordering::Relaxed),
            net_tx_bytes: self.net_tx.load(Ordering::Relaxed),
            zstd_compress_bytes: self.zstd_compress.load(Ordering::Relaxed),
            zstd_decompress_bytes: self.zstd_decompress.load(Ordering::Relaxed),
            envelope_rebuilds: self.envelope_rebuilds.load(Ordering::Relaxed),
            json_bytes: self.json.load(Ordering::Relaxed),
            hex_bytes: self.hex.load(Ordering::Relaxed),
            allocations: self.allocs.load(Ordering::Relaxed),
            frames: self.frames.load(Ordering::Relaxed),
            syscalls: self.syscalls.load(Ordering::Relaxed),
            cpu_ns: self.cpu_ns.load(Ordering::Relaxed),
            ..CostCounter::default()
        }
    }

    fn clear(&self) {
        for field in [
            &self.requests,
            &self.errors,
            &self.disk_read,
            &self.disk_write,
            &self.net_rx,
            &self.net_tx,
            &self.zstd_compress,
            &self.zstd_decompress,
            &self.envelope_rebuilds,
            &self.json,
            &self.hex,
            &self.allocs,
            &self.frames,
            &self.syscalls,
            &self.cpu_ns,
        ] {
            field.store(0, Ordering::Relaxed);
        }
    }
}

/// Lock-free sharded metrics collector.
pub struct Metrics {
    shards: [Shard; METRIC_SHARDS],
    process_cpu_ns: AtomicU64,
    rss_bytes: AtomicU64,
    peak_rss_bytes: AtomicU64,
}

impl fmt::Debug for Metrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Metrics").finish_non_exhaustive()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Shard::default()),
            process_cpu_ns: AtomicU64::new(0),
            rss_bytes: AtomicU64::new(0),
            peak_rss_bytes: AtomicU64::new(0),
        }
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    fn shard(&self) -> &Shard {
        let index = SHARD_INDEX.with(|index| *index);
        &self.shards[index]
    }

    fn add(field: &AtomicU64, value: u64) {
        if value != 0 {
            field.fetch_add(value, Ordering::Relaxed);
        }
    }

    pub fn add_request_and_cpu(&self, cpu_ns: u64, failed: bool) {
        let shard = self.shard();
        Self::add(&shard.requests, 1);
        Self::add(&shard.cpu_ns, cpu_ns);
        if failed {
            Self::add(&shard.errors, 1);
        }
    }
    pub fn add_disk_read(&self, bytes: u64) {
        Self::add(&self.shard().disk_read, bytes);
    }
    pub fn add_disk_write(&self, bytes: u64) {
        Self::add(&self.shard().disk_write, bytes);
    }
    pub fn add_zstd_compress(&self, bytes: u64) {
        Self::add(&self.shard().zstd_compress, bytes);
    }
    pub fn add_zstd_decompress(&self, bytes: u64) {
        Self::add(&self.shard().zstd_decompress, bytes);
    }
    pub fn add_envelope_rebuilds(&self, count: u64) {
        Self::add(&self.shard().envelope_rebuilds, count);
    }
    pub fn add_json(&self, bytes: u64) {
        Self::add(&self.shard().json, bytes);
    }
    pub fn add_hex(&self, bytes: u64) {
        Self::add(&self.shard().hex, bytes);
    }
    pub fn add_alloc(&self, bytes: u64) {
        Self::add(&self.shard().allocs, bytes);
    }
    pub fn add_syscalls(&self, count: u64) {
        Self::add(&self.shard().syscalls, count);
    }
    pub fn add_network(&self, rx: u64, tx: u64, frames: u64) {
        let shard = self.shard();
        Self::add(&shard.net_rx, rx);
        Self::add(&shard.net_tx, tx);
        Self::add(&shard.frames, frames);
    }

    pub fn snapshot(&self) -> CostCounter {
        let mut counter = CostCounter::default();
        for shard in &self.shards {
            counter.merge(&shard.load());
        }
        let mut sample = CostCounter::default();
        sample.sample_process();
        counter.rss_bytes = sample.rss_bytes;
        counter.peak_rss_bytes = self
            .peak_rss_bytes
            .fetch_max(sample.rss_bytes, Ordering::Relaxed)
            .max(sample.rss_bytes);
        counter.process_cpu_ns = sample.process_cpu_ns;
        self.process_cpu_ns
            .store(sample.process_cpu_ns, Ordering::Relaxed);
        self.rss_bytes.store(sample.rss_bytes, Ordering::Relaxed);
        counter
    }

    pub fn reset(&self) {
        for shard in &self.shards {
            shard.clear();
        }
    }
}

/// Per-operation timer updating requests/cpu/errors.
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
            metrics.add_request_and_cpu(nanos, failed);
        }
    }
}
