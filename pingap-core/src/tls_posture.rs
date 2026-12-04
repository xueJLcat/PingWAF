//! Latest TLS measurements per authorized site UUID and origin pool.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// One observed downstream TLS posture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsPostureSample {
    /// Negotiated TLS version (e.g. `TLSv1.3`).
    pub tls_version: Option<String>,
    /// Negotiated key-exchange group (e.g. `X25519MLKEM768`).
    pub kx_group: Option<String>,
    /// Whether the group is a hybrid post-quantum one.
    pub pq: Option<bool>,
}

fn store() -> &'static Mutex<HashMap<String, TlsPostureSample>> {
    static STORE: OnceLock<Mutex<HashMap<String, TlsPostureSample>>> =
        OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Records the latest sample for an authorized site. A sample with neither a group
/// nor a version (the backend could not report one) is ignored, so it never
/// erases a previous observation.
pub fn record_tls_posture(key: &str, sample: TlsPostureSample) {
    if sample.kx_group.is_none() && sample.tls_version.is_none() {
        return;
    }
    if let Ok(mut map) = store().lock() {
        map.insert(key.to_string(), sample);
    }
}

/// A copy of every recorded sample, keyed by site UUID.
pub fn tls_posture_snapshot() -> Vec<(String, TlsPostureSample)> {
    store()
        .lock()
        .map(|map| {
            map.iter()
                .map(|(key, sample)| (key.clone(), sample.clone()))
                .collect()
        })
        .unwrap_or_default()
}

/// One observed upstream (origin) TLS posture, keyed by pool.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamTlsPosture {
    /// Origin pool id (`site_upstream_pools.id`).
    pub pool_id: String,
    /// Negotiated key-exchange group (e.g. `X25519MLKEM768`).
    pub kx_group: Option<String>,
    /// Whether the group is a hybrid post-quantum one.
    pub pq: Option<bool>,
}

fn upstream_store() -> &'static Mutex<HashMap<String, UpstreamTlsPosture>> {
    static STORE: OnceLock<Mutex<HashMap<String, UpstreamTlsPosture>>> =
        OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Records the latest probe result for a pool.
pub fn record_upstream_posture(sample: UpstreamTlsPosture) {
    if sample.pool_id.is_empty() {
        return;
    }
    if let Ok(mut map) = upstream_store().lock() {
        map.insert(sample.pool_id.clone(), sample);
    }
}

/// A copy of every recorded upstream probe result.
pub fn upstream_posture_snapshot() -> Vec<UpstreamTlsPosture> {
    upstream_store()
        .lock()
        .map(|map| map.values().cloned().collect())
        .unwrap_or_default()
}
