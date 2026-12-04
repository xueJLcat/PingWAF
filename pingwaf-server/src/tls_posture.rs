//! The TLS backend the control-plane binary was built with.
//!
//! `pingwaf-server` is compiled into the same binary as the data plane, but it
//! cannot depend on `pingap-certificate` (that crate requires exactly one TLS
//! backend feature, and the server crate is also checked on its own). The
//! entry point therefore publishes the backend once at startup, and the SSL
//! posture API reads it here.

use std::sync::OnceLock;

/// Backend facts the console can display.
#[derive(Debug, Clone)]
pub struct TlsBackendInfo {
    /// `openssl` or `rustls`.
    pub backend: String,
    /// Whether the backend can negotiate `X25519MLKEM768`.
    pub pq_available: bool,
    /// OpenSSL runtime version, when the backend is OpenSSL.
    pub openssl_version: Option<String>,
}

static INFO: OnceLock<TlsBackendInfo> = OnceLock::new();

/// Publishes the backend facts. The first call wins; later calls are ignored
/// (the values are compile-time constants).
pub fn set(backend: &str, pq_available: bool, openssl_version: Option<String>) {
    let _ = INFO.set(TlsBackendInfo {
        backend: backend.to_string(),
        pq_available,
        openssl_version,
    });
}

/// The published facts, or a conservative default before `set` runs (tests).
pub fn get() -> &'static TlsBackendInfo {
    INFO.get_or_init(|| TlsBackendInfo {
        backend: "unknown".to_string(),
        pq_available: false,
        openssl_version: None,
    })
}
