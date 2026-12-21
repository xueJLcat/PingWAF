//! Agent inventory: which agents are registered, whether they are currently
//! connected, and the commands the dashboard can push at them.

mod package;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Json;
use axum::Router;
use chrono::{DateTime, Utc};
use pingwaf_proto::control_plane::{
    BlockIpCommand, FlushLogsCommand, PurgeCacheCommand, RestartAgentCommand,
    ServerCommand,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, Set, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::common::{
    load_site_read, non_empty, normalise_tags, parse_optional_datetime,
    parse_uuid, require_write, scope_site, Page, Pagination, MAX_PURGE_URLS,
};
use crate::api::error::ApiError;
use crate::api::keys::mint_key;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::grpc::config::now_timestamp;
use crate::models::{
    agent, agent_sites, agent_status, api_key, control_plane_certificate,
    host_sample, permission, site, tls_source,
};

/// `pingwaf.CommandType` values, spelled out so the control plane does not depend
/// on prost's enum variant naming.
pub mod command_type {
    pub const RULE_UPDATE: i32 = 1;
    pub const CONFIG_RELOAD: i32 = 2;
    pub const BLOCK_IP: i32 = 3;
    pub const UNBLOCK_IP: i32 = 4;
    pub const PURGE_CACHE: i32 = 5;
    pub const UPDATE_SITE: i32 = 6;
    pub const RESTART_AGENT: i32 = 7;
    pub const FLUSH_LOGS: i32 = 8;
}

/// Upper bound on the `block_ip` duration a dashboard command may carry, in
/// seconds (365 days). `0` keeps its protocol meaning of "until unblocked" and
/// stays valid; anything beyond a year is a typo or an attempt to pin a block
/// nobody will remember to remove. Negative values are refused rather than
/// clamped, so a client that meant "forever" has to spell it `0`.
const MAX_BLOCK_DURATION_SECONDS: i64 = 86_400 * 365;

/// Cap on tag selectors in one command; nothing populates tags yet, so any
/// non-trivial list is a mistake.
const MAX_PURGE_TAGS: usize = 100;
/// Cap on one url or tag selector. The longest legitimate entry is an absolute
/// url with a long path and query string; 2 KiB is far past that and stops a
/// single string from bloating a command that is mirrored to every agent.
const MAX_PURGE_SELECTOR_LEN: usize = 2048;

/// Cap on an operator-visible agent label. Long enough for a descriptive
/// note, short enough that it cannot be used to smuggle a paragraph into the
/// inventory table.
const MAX_DISPLAY_NAME_LEN: usize = 100;

/// Agent row enriched with live connection information.
#[derive(Debug, Serialize)]
pub struct AgentResponse {
    pub id: Uuid,
    pub site_id: Option<Uuid>,
    pub site_domain: Option<String>,
    /// `all` (legacy: every site owned by the API key) or `selected`.
    pub site_scope: String,
    /// Whether this agent may run ACME issuance and receive DNS provider
    /// credentials. Consumer-only edges are false: they serve the PEM without
    /// ever seeing the provider token.
    pub acme_issuer: bool,
    /// Operator-assigned cluster labels. A site whose `target_tags` intersect
    /// these is delivered to this agent regardless of its site scope.
    pub tags: Vec<String>,
    /// Sites assigned to a `selected` agent (empty for `all`).
    pub site_ids: Vec<Uuid>,
    /// Domains matching `site_ids`, in the same order.
    pub site_domains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) entry_summary: Option<crate::grpc::NodeSummary>,
    pub hostname: String,
    /// Operator-editable label; `null` means "use the hostname".
    ///
    /// The inventory stores one identity per row — `hostname` — and matches a
    /// re-registration on it, so this is a label, never an identity.
    pub display_name: Option<String>,
    /// Display name of the node, falling back to `hostname`.
    ///
    /// Emitted because the node view (`GET /system/nodes`) names the field
    /// `name`; carrying both keeps one shape for the console without breaking
    /// callers that already read `hostname`.
    pub name: String,
    pub ip_address: String,
    /// Egress address as seen from the public internet, empty when unknown.
    pub public_ip: Option<String>,
    /// First LAN address that is not loopback or a container/bridge interface.
    pub private_ip: Option<String>,
    /// Address the control plane accepted the agent's heartbeat stream from.
    ///
    /// Different from `public_ip`: that one is the agent's own guess at its
    /// egress address, while this is the TCP peer the control plane actually
    /// saw, so it survives NAT and a lying/broken probe.
    pub peer_ip: Option<String>,
    /// When `peer_ip` was last observed on a live stream.
    pub peer_ip_seen_at: Option<DateTime<Utc>>,
    pub version: Option<String>,
    pub os_info: Option<String>,
    pub cpu_cores: Option<i32>,
    /// Legacy single figure, still emitted for callers that read it: the
    /// capacity at registration, the usage from the first heartbeat on.
    pub memory_bytes: Option<i64>,
    /// RAM the node has, in bytes, as reported at registration. `None` for a
    /// row that has not re-registered since migration 000064 and had no probe
    /// sample to backfill from.
    pub total_memory_bytes: Option<i64>,
    /// RAM in use on the node, in bytes, as reported by the last heartbeat.
    /// `None` until the first heartbeat after migration 000064.
    pub used_memory_bytes: Option<i64>,
    /// RSS of the agent process itself, as reported by the last heartbeat.
    /// `None` = never reported (pre-field agent build); not zero.
    pub process_rss_bytes: Option<i64>,
    pub status: String,
    /// Why the node is `degraded`: the reload its data plane could not apply,
    /// as of the last heartbeat. `null` when the configuration is in effect
    /// or the node is not connected.
    pub status_reason: Option<String>,
    /// Access-log and security-event entries the node discarded since its
    /// agent process started, as of its last heartbeat: its queue overflowed
    /// while the control plane was unreachable, or the control plane refused
    /// to store them. `0` also for agents too old to report it.
    pub logs_dropped: u64,
    pub api_key_id: Option<Uuid>,
    pub config_hash: Option<String>,
    /// The configuration hash this control plane last issued to the agent.
    /// `None` when this process never issued one (for example right after a
    /// restart).
    pub expected_config_hash: Option<String>,
    /// Whether the agent reports the configuration that was last issued to it.
    /// `false` means the push was never applied; the agent's log carries the
    /// reason (the bundle may have failed to decode).
    pub config_in_sync: bool,
    pub last_heartbeat: Option<DateTime<Utc>>,
    /// Same instant as `last_heartbeat`, under the name the node view
    /// (`GET /system/nodes`) uses. `null` = the agent has never heartbeated.
    pub last_seen: Option<DateTime<Utc>>,
    /// When the agent last applied a full site config; null = never synced.
    pub last_config_sync_at: Option<DateTime<Utc>>,
    pub manual_sync: Option<crate::grpc::ManualSyncReceipt>,
    /// When the agent last applied a per-site rule bundle; null = never.
    pub last_policy_sync_at: Option<DateTime<Utc>>,
    pub registered_at: DateTime<Utc>,
    /// True while the agent holds an open heartbeat stream.
    pub connected: bool,
    /// Commands waiting for the agent to reconnect.
    pub pending_commands: usize,
    /// Whether the gRPC control plane the agents connect to serves TLS.
    /// `false` means plaintext traffic (degraded mode).
    pub grpc_tls: bool,
    /// Public `host:port` a tunnel connector dials to reach this node's tunnel
    /// listener; `null` = the node is not offered as a tunnel ingress.
    pub tunnel_ingress_addr: Option<String>,
    /// The address the node's tunnel listener actually bound; `null` = off.
    pub tunnel_listener_addr: Option<String>,
    /// Lower-case hex SHA-256 of the listener's certificate leaf, which
    /// connectors pin.
    pub tunnel_cert_sha256: Option<String>,
    /// Why a configured tunnel listener is not running; `null` when it is
    /// active or was never configured.
    pub tunnel_listener_error: Option<String>,
}

/// `PUT /agents/{agent_id}/sites` — narrow or widen an agent's site scope.
#[derive(Debug, Deserialize)]
pub struct UpdateSitesRequest {
    /// `all` (legacy behaviour) or `selected`.
    pub scope: String,
    #[serde(default)]
    pub site_ids: Vec<Uuid>,
    /// Omitted by legacy clients. Compare the original assignment on every retry.
    expected: Option<AssignmentSnapshot>,
}

#[derive(Debug, Deserialize)]
struct AssignmentSnapshot {
    site_scope: String,
    site_id: Option<Uuid>,
    site_ids: std::collections::BTreeSet<Uuid>,
    tags: std::collections::BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub include_entries: bool,
    #[serde(flatten)]
    pub pagination: Pagination,
    pub site_id: Option<String>,
    /// Preview eligible nodes before applying new site delivery tags.
    pub delivery_candidate_for: Option<String>,
    pub status: Option<String>,
    pub search: Option<String>,
}

/// Window and paging for the probe history endpoint.
#[derive(Debug, Deserialize)]
pub struct SamplesQuery {
    #[serde(flatten)]
    pub pagination: Pagination,
    /// Inclusive lower bound, RFC 3339.
    pub from: Option<String>,
    /// Exclusive upper bound, RFC 3339.
    pub to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CommandRequest {
    /// One of `restart`, `purge_cache`, `block_ip`, `unblock_ip`, `reload`.
    pub command: String,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub duration_seconds: Option<i64>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default = "default_graceful")]
    pub graceful: bool,
}

fn default_graceful() -> bool {
    true
}

/// Rename request: `display_name` is the label shown instead of the hostname.
///
/// Omitting the field, sending `null`, or sending an empty/blank string all
/// clear it, so the hostname shows again. The hostname itself is reported by
/// the agent and cannot be changed here — registration matches on it.
#[derive(Debug, Deserialize, Default)]
pub struct UpdateAgentRequest {
    /// Tri-state: absent leaves the stored label alone, `null` clears it, a
    /// string sets it. It used to be a plain `Option<String>`, which made an
    /// update that only touched another field silently clear the label.
    #[serde(default, deserialize_with = "deserialize_present_nullable")]
    pub display_name: Option<Option<String>>,
    /// Public `host:port` a tunnel connector should dial to reach this agent's
    /// tunnel listener. Absent leaves the stored value alone; an empty string
    /// clears it (the agent stops being offered as a tunnel ingress).
    #[serde(default)]
    pub tunnel_ingress_addr: Option<String>,
    /// Whether the agent may issue ACME certificates and receive DNS provider
    /// credentials. Absent leaves the stored value alone. Turning it off makes
    /// the agent a consumer: it keeps serving the distributed PEM but stops
    /// receiving `acme_dns_config` and stops opening orders.
    #[serde(default)]
    pub acme_issuer: Option<bool>,
    /// Replaces the whole tag list; absent leaves it alone, `[]` clears it.
    /// A change re-pushes the agent's bundle, because visibility (which sites
    /// a tag-targeted site delivers to) changes with it.
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

/// Deserializes a present-but-nullable field into `Option<Option<T>>`.
///
/// serde only calls this when the key is present, so the outer `Option`
/// separates "absent" (`None`) from a JSON `null` (`Some(None)`).
pub(crate) fn deserialize_present_nullable<'de, D, T>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Normalises an operator-supplied tunnel ingress address.
///
/// It is the address a connector dials, so it is validated as `host:port` by
/// the same parser the tunnel data plane uses: an ingress the connector could
/// not dial would be advertised to every connector and fail every session.
fn normalise_ingress_addr(raw: &str) -> Result<Option<String>, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    pingwaf_tunnel::protocol::normalize_target(trimmed)
        .map(Some)
        .ok_or_else(|| {
            ApiError::BadRequest(format!(
                "tunnel_ingress_addr '{trimmed}' is not a host:port"
            ))
        })
}

/// Normalises an operator-supplied label: trimmed, blank becomes `None`, and
/// the length/control-character limits are enforced. Returns the value to
/// store.
fn normalise_display_name(
    raw: Option<String>,
) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_DISPLAY_NAME_LEN {
        return Err(ApiError::BadRequest(format!(
            "display_name must be at most {MAX_DISPLAY_NAME_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "display_name must not contain control characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Enrollment options. The minted key does not expire: a node is admitted as
/// long as the token is valid, and it is revoked by deleting the key.
#[derive(Debug, Deserialize, Default)]
pub struct EnrollRequest {
    /// Name recorded on the minted key, so it can be told apart in the key list.
    #[serde(default)]
    pub name: Option<String>,
    /// Control-plane address the agent should dial, e.g.
    /// `https://waf.example.com:9090`.
    ///
    /// Optional: the console pre-fills it with the dashboard address, and when
    /// it is absent the endpoint falls back to the host the operator reached
    /// the dashboard on. A value is accepted only when it is a bare
    /// `http(s)://host[:port]` — the string is embedded in a copy-pasted shell
    /// command, so anything that could change its meaning is rejected instead
    /// of escaped.
    #[serde(default)]
    pub server_url: Option<String>,
}

/// Everything the operator needs to bring a node online: the key, the endpoint
/// to connect to, and the command that uses both.
#[derive(Serialize)]
pub struct EnrollResponse {
    pub key_id: Uuid,
    /// Returned once. Feed this to the hidden prompt, never a shell argument.
    pub token: String,
    pub agent_package: package::PackageInfo,
    /// gRPC endpoint the agent connects to.
    pub server_url: String,
    /// Downloads the matching archive from this console and checks its digest.
    pub install_command: String,
    /// `self_signed` or `uploaded`; `unknown` when no certificate row exists.
    pub certificate_source: String,
    /// Subject alternative names of the served certificate, for display.
    pub certificate_sans: Vec<String>,
    /// Trust anchor the agent has to pin (`--server-ca-cert`). Present only for
    /// a self-signed certificate; an uploaded public chain needs no pinning.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_ca_pem: Option<String>,
    /// Name used for SNI and certificate verification (`--server-tls-name`)
    /// when the dialled host is not one of the certificate's SANs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_tls_name: Option<String>,
    /// Operator-facing note when the command could not be made to work as-is
    /// (for example a certificate that names no DNS host at all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_warning: Option<String>,
}

/// Port assumed when the operator's address omits one.
const DEFAULT_GRPC_PORT: &str = "9090";

/// A validated control-plane address.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ControlPlaneEndpoint {
    /// `scheme://host:port`, ready to be embedded in the command.
    url: String,
    /// Host alone (no brackets, no port), lower-cased for SAN comparison.
    host: String,
}

impl ControlPlaneEndpoint {
    fn is_loopback(&self) -> bool {
        self.host == "localhost"
            || self
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }
}

/// Validates and normalises the address an agent dials.
///
/// The value is embedded in a shell command, so only characters that are inert
/// in every shell are accepted: an `http(s)` scheme, a hostname or a bracketed
/// IPv6 literal, and an optional port. Paths, queries, credentials, whitespace,
/// quotes and metacharacters are rejected rather than escaped — a typo fails
/// here instead of on the node.
fn parse_server_url(raw: &str) -> Result<ControlPlaneEndpoint, ApiError> {
    parse_endpoint(raw, DEFAULT_GRPC_PORT)
}

fn parse_endpoint(
    raw: &str,
    default_port: &str,
) -> Result<ControlPlaneEndpoint, ApiError> {
    let invalid = |reason: &str| {
        ApiError::BadRequest(format!("invalid server_url: {reason}"))
    };
    if raw.chars().any(char::is_control) {
        return Err(invalid("control characters are not allowed"));
    }
    let value = raw.trim();
    if value.is_empty() {
        return Err(invalid("must not be empty"));
    }
    let (scheme, rest) = if let Some(rest) = value.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = value.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(invalid("must start with http:// or https://"));
    };

    let (host, port, ipv6) = if let Some(rest) = rest.strip_prefix('[') {
        // Bracketed IPv6 literal: `[2001:db8::1]` or `[2001:db8::1]:9090`.
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(invalid("unterminated IPv6 literal"));
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid("invalid IPv6 literal"));
        }
        let port = match tail {
            "" => default_port.to_string(),
            tail => {
                let Some(port) = tail.strip_prefix(':') else {
                    return Err(invalid(
                        "unexpected characters after the IPv6 literal",
                    ));
                };
                parse_port(port)?
            },
        };
        (host.to_string(), port, true)
    } else {
        let (host, port) = match rest.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        };
        if host.is_empty() {
            return Err(invalid("missing host"));
        }
        if !host.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_'
        }) {
            return Err(invalid(
                "host may only contain letters, digits, '.', '-' and '_'",
            ));
        }
        if host.len() > 253
            || host.split('.').any(|part| {
                part.is_empty()
                    || part.len() > 63
                    || part.starts_with('-')
                    || part.ends_with('-')
            })
            || (host.bytes().all(|c| c == b'.' || c.is_ascii_digit())
                && host.parse::<std::net::Ipv4Addr>().is_err())
        {
            return Err(invalid("malformed host"));
        }
        let port = match port {
            Some(port) => parse_port(port)?,
            None => default_port.to_string(),
        };
        (host.to_string(), port, false)
    };

    let host_for_url = if ipv6 {
        format!("[{host}]")
    } else {
        host.clone()
    };
    Ok(ControlPlaneEndpoint {
        url: format!("{scheme}://{host_for_url}:{port}"),
        host: host.to_ascii_lowercase(),
    })
}

/// Parses a TCP port, rejecting zero and anything above `u16::MAX`.
fn parse_port(raw: &str) -> Result<String, ApiError> {
    let invalid = || {
        ApiError::BadRequest(
            "invalid server_url: port must be 1-65535".to_string(),
        )
    };
    if raw.is_empty()
        || raw.len() > 5
        || !raw.chars().all(|ch| ch.is_ascii_digit())
    {
        return Err(invalid());
    }
    let port: u16 = raw.parse().map_err(|_| invalid())?;
    if port == 0 {
        return Err(invalid());
    }
    Ok(port.to_string())
}

/// Whether one of the certificate's SANs names `host`.
///
/// IP literals are compared after parsing, so `[::1]` in the URL matches
/// `::1` in the certificate.
fn san_covers_host(sans: &[String], host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    let host_ip = host.parse::<std::net::IpAddr>().ok();
    sans.iter().any(|san| {
        let san = san.trim().to_ascii_lowercase();
        if san == host
            || (host_ip.is_none() && super::ssl::wildcard_covers(&san, &host))
        {
            return true;
        }
        match (host_ip, san.parse::<std::net::IpAddr>().ok()) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        }
    })
}

/// Picks the name to verify the certificate against when the dialled host is
/// not one of its SANs.
///
/// Prefers the certificate's common name (when it is also a SAN, which is what
/// every generated pair carries), then the first non-`localhost` DNS SAN.
/// Returns `None` when the certificate names no DNS host at all — an IP-only
/// certificate cannot be verified under a hostname.
fn pick_tls_name(sans: &[String], common_name: Option<&str>) -> Option<String> {
    let is_dns_name =
        |name: &str| rustls::pki_types::DnsName::try_from(name).is_ok();
    let dns_sans: Vec<&str> = sans
        .iter()
        .map(|san| san.trim())
        .filter(|san| !san.is_empty() && is_dns_name(san))
        .collect();
    let common_name = common_name
        .map(str::trim)
        .filter(|cn| !cn.is_empty() && is_dns_name(cn));
    if let Some(common_name) = common_name {
        if dns_sans
            .iter()
            .any(|san| san.eq_ignore_ascii_case(common_name))
        {
            return Some(common_name.to_ascii_lowercase());
        }
    }
    dns_sans
        .iter()
        .find(|san| !san.eq_ignore_ascii_case("localhost"))
        .or_else(|| dns_sans.first())
        .map(|san| san.to_ascii_lowercase())
}

/// The TLS facts an enrollment command needs, derived from the served
/// certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EnrollmentTls {
    certificate_source: String,
    certificate_sans: Vec<String>,
    server_ca_pem: Option<String>,
    server_tls_name: Option<String>,
    certificate_warning: Option<String>,
}

/// Derives the trust material for a given dialled host.
///
/// A self-signed certificate is its own trust anchor, so it is returned for the
/// agent to pin. An uploaded chain is treated as publicly trusted: pinning its
/// leaf would break the node at the next renewal.
fn enrollment_tls(
    host: &str,
    cert: Option<&control_plane_certificate::Model>,
) -> EnrollmentTls {
    let Some(cert) = cert else {
        return EnrollmentTls {
            certificate_source: "unknown".to_string(),
            certificate_sans: Vec::new(),
            server_ca_pem: None,
            server_tls_name: None,
            certificate_warning: Some(
                "the control plane has no stored certificate; the command \
                 assumes the gRPC endpoint is publicly trusted"
                    .to_string(),
            ),
        };
    };
    let sans = serde_json::from_value::<Vec<String>>(cert.sans.clone())
        .unwrap_or_default();
    let covered = san_covers_host(&sans, host);
    let self_signed = cert.source == tls_source::SELF_SIGNED;
    let tls_name = if covered {
        None
    } else {
        pick_tls_name(&sans, cert.common_name.as_deref())
    };
    let warning = if !covered && tls_name.is_none() {
        Some(format!(
            "the control plane certificate does not name {host} and carries \
             no DNS name to verify against; upload a certificate covering \
             {host}, or dial a name the certificate carries"
        ))
    } else {
        None
    };
    EnrollmentTls {
        certificate_source: cert.source.clone(),
        certificate_sans: sans,
        server_ca_pem: self_signed.then(|| cert.cert_pem.clone()),
        server_tls_name: tls_name,
        certificate_warning: warning,
    }
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/agents", get(list))
        .route("/agents/enroll", post(enroll))
        .route("/agent-package/{version}/{platform}", get(package::download))
        .route("/agents/{agent_id}", get(show).patch(update).delete(remove))
        .route("/agents/{agent_id}/site-entries", get(node_entries))
        .route("/agents/{agent_id}/sites", get(scope_options).put(update_sites))
        .route("/agents/{agent_id}/samples", get(samples))
        .route("/agents/{agent_id}/commands", post(send_command))
        .route("/agents/{agent_id}/static-roots", get(static_roots).put(update_static_root))
        .route("/agents/{agent_id}/listener-policy", get(listener_policy).put(update_listener_policy))
        .route("/agents/flush-logs", post(flush_logs))
}

async fn root_report(state: &AppState, id: Uuid, current: &AuthUser) -> Result<pingwaf_proto::StaticRootRegistry, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    load_agent(state, id, current).await?;
    state.agents.ingress_listeners(id, std::time::Duration::from_secs(90)).await
        .ok_or_else(|| ApiError::Conflict("节点离线或尚未上报监听信息".into()))?
        .static_root_registry.ok_or_else(|| ApiError::Conflict("节点尚未启用静态目录管理，请检查节点版本及受管监听".into()))
}

async fn directory_users(state: &AppState, id: Uuid) -> Result<std::collections::BTreeMap<String, Vec<String>>, ApiError> {
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    let rows = state.db.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT DISTINCT s.site_handler->>'directory_id' AS directory_id, s.domain
         FROM sites s JOIN panel_site_listeners a ON a.site_id=s.id
         WHERE a.agent_id=$1 AND s.site_handler->>'kind'='static' ORDER BY s.domain", [id.into()])).await?;
    let mut users = std::collections::BTreeMap::<String, Vec<String>>::new();
    for row in rows { users.entry(row.try_get("", "directory_id")?).or_default().push(row.try_get("", "domain")?); }
    Ok(users)
}

async fn static_roots(State(state): State<AppState>, current: AuthUser, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    load_agent(&state, id, &current).await?;
    let inventory = state.agents.ingress_listeners(id, std::time::Duration::from_secs(90)).await
        .ok_or_else(|| ApiError::Conflict("节点离线或缺少目录清单".into()))?;
    let report = inventory.static_root_registry.ok_or_else(|| ApiError::Conflict("节点尚未启用静态目录管理".into()))?;
    Ok(Json(serde_json::json!({"revision":report.revision,"paths":report.paths,"public_root":report.public_root,
        "digests":inventory.static_directories,"supports_directory_import":inventory.supports_directory_import,
        "last_command":report.last_command,"last_error":report.last_error,"sites":directory_users(&state,id).await?})))
}

#[derive(Deserialize)]
struct DirectoryChange { revision: String, identifier: String, path: Option<String> }

async fn listener_policy(State(state): State<AppState>, current: AuthUser, Path(id): Path<Uuid>)
    -> Result<Json<serde_json::Value>, ApiError> {
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    current.require_admin().map_err(ApiError::from)?;
    load_agent(&state, id, &current).await?;
    let policy = crate::listener_policy::read(&state.db, id).await?;
    let rows = state.db.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT l.site_id, s.domain, l.port, l.status FROM panel_site_listeners l JOIN sites s ON s.id=l.site_id
         WHERE l.agent_id=$1 ORDER BY s.domain,l.port", [id.into()])).await?;
    let mut sites = Vec::new();
    for row in rows {
        sites.push(serde_json::json!({"site_id":row.try_get::<Uuid>("","site_id")?, "domain":row.try_get::<String>("","domain")?,
            "port":row.try_get::<i32>("","port")?, "status":row.try_get::<String>("","status")?}));
    }
    let report = state.agents.ingress_listeners(id, std::time::Duration::from_secs(60)).await;
    let observed = report.as_ref().and_then(|r|r.panel.as_ref()).map(|p| {
        let sockets: Vec<_> = p.sockets.iter().filter_map(|s| {
            let entry = s.listener.as_ref()?;
            Some(serde_json::json!({"address":s.address, "port":entry.port, "protocol":if entry.protocol()==pingwaf_proto::IngressProtocol::Https {"https"} else {"http"},
                "bound":entry.state()==pingwaf_proto::IngressBindState::Bound, "error":s.error}))
        }).collect();
        serde_json::json!({"desired_generation":p.desired_generation,"applied_generation":p.applied_generation,
            "policy_revision":p.policy_revision,"sockets":sockets})
    });
    Ok(Json(serde_json::json!({"policy":policy,"sites":sites,"online":report.is_some(),"observed":observed})))
}

async fn require_listener_capability(state: &AppState, id: Uuid) -> Result<(),ApiError> {
    if state.agents.ingress_listeners(id,std::time::Duration::from_secs(60)).await.is_some_and(|r|r.panel.is_none()) {
        return Err(ApiError::Conflict("节点版本不支持面板下发监听，请先升级节点".into()));
    }
    Ok(())
}

async fn update_listener_policy(State(state): State<AppState>, current: AuthUser, Path(id): Path<Uuid>,
    Json(mut policy): Json<crate::listener_policy::Policy>) -> Result<Json<crate::listener_policy::Policy>, ApiError> {
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    current.require_admin().map_err(ApiError::from)?;
    load_agent(&state, id, &current).await?;
    require_listener_capability(&state,id).await?;
    policy.normalize().map_err(ApiError::BadRequest)?;
    let tx = state.db.begin().await?;
    let updated = tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE node_listener_policies SET addresses=$2, revision=revision+1, updated_by=$3 WHERE id=$1 AND revision=$4",
        [id.into(), policy.addresses.clone().into(), current.email.clone().into(), policy.revision.into()])).await?;
    if updated.rows_affected() != 1 { return Err(ApiError::Conflict("listener policy changed; refresh the node".into())); }
    tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "DELETE FROM node_listener_overrides WHERE agent_id=$1", [id.into()])).await?;
    for item in &policy.overrides {
        tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "INSERT INTO node_listener_overrides(agent_id,site_id,port,addresses) VALUES ($1,$2,$3,$4)",
            [id.into(), item.site_id.into(), i32::from(item.port).into(), item.addresses.clone().into()])).await?;
    }
    let result = crate::listener_policy::read(&tx, id).await?;
    tx.commit().await?;
    crate::grpc::notify_all_config_changed(&state, Some(&current.email)).await;
    Ok(Json(result))
}

async fn update_static_root(State(state): State<AppState>, current: AuthUser, Path(id): Path<Uuid>,
    Json(change): Json<DirectoryChange>) -> Result<Response, ApiError> {
    let report = root_report(&state, id, &current).await?;
    if report.revision.is_empty() || report.revision != change.revision {
        return Err(ApiError::Conflict("清单已变化或不可用，请刷新".into()));
    }
    if change.identifier.is_empty() || change.identifier.len() > 64
        || !change.identifier.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c,b'_'|b'-'))
        || change.path.as_ref().is_some_and(|p| !p.starts_with('/') || p.len()>1024 || p.chars().any(char::is_control)) {
        return Err(ApiError::BadRequest("目录标识或绝对路径无效".into()));
    }
    if directory_users(&state,id).await?.contains_key(&change.identifier) {
        return Err(ApiError::Conflict("已有站点引用此目录，请先调整站点配置".into()));
    }
    let command_id = Uuid::new_v4().to_string();
    tracing::info!(agent=%id, actor=%current.id, identifier=%change.identifier, old=?report.paths.get(&change.identifier), new=?change.path, %command_id, "request static directory update");
    let command = ServerCommand { command_id: command_id.clone(), issued_at: now_timestamp(), r#type: pingwaf_proto::CommandType::CommandUpdateStaticRoot as i32,
        payload: Some(pingwaf_proto::server_command::Payload::UpdateStaticRoot(pingwaf_proto::UpdateStaticRoot {
            revision:change.revision, identifier:change.identifier, path:change.path
        })) };
    if !state.agents.send_command_now(&id,command).await { return Err(ApiError::Conflict("节点已断开连接".into())); }
    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({"command_id":command_id}))).into_response())
}

/// Permissions of the key an enrollment mints.
///
/// Only `agent`, deliberately. The same key downloads the archive and
/// registers the agent. A read grant would allow console access via MCP.
fn enroll_key_permissions() -> Vec<String> {
    vec![permission::AGENT.to_string()]
}

fn enrollment_endpoint(
    config: &crate::config::ServerConfig,
    origin: &ControlPlaneEndpoint,
    explicit: Option<&str>,
) -> Result<ControlPlaneEndpoint, ApiError> {
    if let Some(url) = explicit {
        return parse_server_url(url);
    }
    let scheme = if config.grpc_tls_enabled() {
        "https"
    } else {
        "http"
    };
    let port = config
        .grpc_addr
        .rsplit_once(':')
        .map(|(_, p)| p)
        .unwrap_or(DEFAULT_GRPC_PORT);
    let host = if origin.host.contains(':') {
        format!("[{}]", origin.host)
    } else {
        origin.host.clone()
    };
    parse_server_url(&format!("{scheme}://{host}:{port}"))
}

fn grpc_enrollment_tls(
    config: &crate::config::ServerConfig,
    endpoint: &ControlPlaneEndpoint,
    cert: Option<&control_plane_certificate::Model>,
) -> EnrollmentTls {
    let encrypted = endpoint.url.starts_with("https://");
    let mut tls = if encrypted
        && config.grpc_tls_enabled()
        && config.grpc_tls_cert.is_none()
    {
        enrollment_tls(&endpoint.host, cert)
    } else {
        EnrollmentTls {
            certificate_source: "unknown".into(),
            certificate_sans: vec![],
            server_ca_pem: None,
            server_tls_name: None,
            certificate_warning: Some(if encrypted {
                "The gRPC endpoint uses a separate certificate or proxy. Verify its DNS name and system trust on the agent.".into()
            } else {
                "Plain HTTP sends the agent credential without TLS. Use only on a trusted, protected link.".into()
            }),
        }
    };
    if config
        .grpc_addr
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|addr| addr.ip().is_loopback())
    {
        let warning = tls.certificate_warning.get_or_insert_with(String::new);
        if !warning.is_empty() {
            warning.push(' ');
        }
        warning.push_str("gRPC listens on loopback only. Remote nodes need a reachable proxy or tunnel. Confirm the gRPC URL before running.");
    }
    tls
}

/// POST /api/v1/agents/enroll. Complete all fallible command preparation
/// before creating a persistent agent key.
async fn enroll(
    State(state): State<AppState>,
    current: AuthUser,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Json(payload): Json<EnrollRequest>,
) -> Result<Response, ApiError> {
    require_write(&current)?;
    let name = non_empty(&payload.name).unwrap_or_else(|| {
        format!("agent-enrollment-{}", Utc::now().format("%Y%m%d-%H%M%S"))
    });
    if name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "name must be at most 100 characters without control characters"
                .into(),
        ));
    }
    let origin = package::console_origin(&state, &headers, &uri)?;
    let endpoint = enrollment_endpoint(
        &state.config,
        &origin,
        payload.server_url.as_deref(),
    )?;
    let certificate =
        crate::api::system_tls::active_certificate(&state).await?;
    if endpoint.url.starts_with("https://") {
        check_grpc_certificate(
            state.grpc_certificate_id.get(),
            certificate.as_ref(),
        )?;
    }
    let panel_tls = (origin.url.starts_with("https://")
        && state.control_tls.is_enabled()
        && !package::forwarded_https(&state, &headers))
    .then(|| enrollment_tls(&origin.host, certificate.as_ref()));
    let tls =
        grpc_enrollment_tls(&state.config, &endpoint, certificate.as_ref());
    let (agent_package, install_command) =
        package::prepare(&origin, panel_tls.as_ref(), &endpoint, &tls)?;
    let (model, token) =
        mint_key(&state, current.id, name, enroll_key_permissions(), None)
            .await?;
    tracing::info!(
        key_id = %model.id,
        requested_by = %current.id,
        server_url = %endpoint.url,
        certificate_source = %tls.certificate_source,
        "agent enrollment created"
    );
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(EnrollResponse {
            key_id: model.id,
            token,
            agent_package,
            server_url: endpoint.url,
            install_command,
            certificate_source: tls.certificate_source,
            certificate_sans: tls.certificate_sans,
            server_ca_pem: tls.server_ca_pem,
            server_tls_name: tls.server_tls_name,
            certificate_warning: tls.certificate_warning,
        }),
    )
        .into_response())
}

fn check_grpc_certificate(
    loaded: Option<&Uuid>,
    active: Option<&control_plane_certificate::Model>,
) -> Result<(), ApiError> {
    if loaded.is_some() && loaded != active.map(|cert| &cert.id) {
        return Err(ApiError::Conflict(
            "The console certificate has changed. Reload the gRPC listener by restarting the control plane before enrolling an agent.".into(),
        ));
    }
    Ok(())
}

/// Legacy endpoint used by tunnel pairing. Enrollment instead derives the
/// gRPC scheme from the listener and resolves the download origin separately.
///
/// The control plane only knows its bind address (`0.0.0.0:9090`), which is not
/// routable from another server, so the port is combined with the host the
/// operator reached the dashboard on.
pub(crate) fn agent_server_url(
    state: &AppState,
    headers: &HeaderMap,
) -> String {
    let port = state
        .config
        .grpc_addr
        .rsplit(':')
        .next()
        .filter(|raw| !raw.is_empty())
        .unwrap_or("9090");
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(host_without_port)
        .filter(|host| !host.is_empty() && *host != "localhost")
        .unwrap_or("localhost");
    let scheme = request_scheme(
        headers,
        state.control_tls.is_enabled(),
        state.config.passkey_trust_forwarded_proto,
    );
    format!("{scheme}://{host}:{port}")
}

/// The scheme the browser used to reach the console.
///
/// The endpoint handed to an agent has to speak the same scheme the operator's
/// browser used: the gRPC listener serves TLS by default, so a hard-coded
/// `http://` produces a command whose plaintext h2 preface hits a TLS port and
/// fails the handshake (the agent only shows a cryptic h2 error). A reverse
/// proxy that terminates TLS hides the browser's scheme, so
/// `X-Forwarded-Proto` is believed first and the `Referer` — which is the
/// console page the operator is looking at — second. Only when neither is
/// usable does the listener decide.
///
/// This value only shapes a piece of copyable text; it never decides how a
/// connection is encrypted, and the endpoint still requires an authenticated
/// caller with write access.
///
/// `X-Forwarded-Proto` is believed only when the deployment opted into
/// trusting forwarded headers (`passkey_trust_forwarded_proto`), the same
/// switch the passkey origin check uses: a direct caller must not be able to
/// talk the control plane into advertising a scheme it never served.
fn request_scheme(
    headers: &HeaderMap,
    tls_enabled: bool,
    trust_forwarded_proto: bool,
) -> &'static str {
    fn known(raw: &str) -> Option<&'static str> {
        let raw = raw.trim();
        if raw.eq_ignore_ascii_case("https") {
            Some("https")
        } else if raw.eq_ignore_ascii_case("http") {
            Some("http")
        } else {
            None
        }
    }

    let forwarded = if trust_forwarded_proto {
        headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .and_then(known)
    } else {
        None
    };
    if let Some(scheme) = forwarded {
        return scheme;
    }
    if let Some(scheme) = headers
        .get(header::REFERER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once("://"))
        .and_then(|(scheme, _)| known(scheme))
    {
        return scheme;
    }
    if tls_enabled {
        "https"
    } else {
        "http"
    }
}

/// Strips the port from a `Host` header value, keeping IPv6 literals intact.
fn host_without_port(raw: &str) -> &str {
    if let Some(end) = raw.find(']') {
        return &raw[..=end];
    }
    match raw.rsplit_once(':') {
        Some((host, _)) if !host.is_empty() => host,
        _ => raw,
    }
}

fn delivery_candidates(site: &site::Model) -> Condition {
    // Tag changes can select an offline or currently unassigned node. Only
    // its grant and legacy single-site binding constrain this preview.
    Condition::all()
        .add(Condition::any().add(agent::Column::SiteId.is_null()).add(agent::Column::SiteId.eq(site.id)))
        .add(sea_orm::sea_query::Expr::cust_with_values(
            "EXISTS (SELECT FROM api_keys k JOIN users u ON u.id=k.user_id
             WHERE k.id=agents.api_key_id AND k.user_id=$1
             AND (cardinality(k.permissions)=0 OR 'agent'=ANY(k.permissions))
             AND (k.expires_at IS NULL OR k.expires_at>now())
             AND NOT u.disabled AND u.role IN ('admin','auditor','viewer'))",
            [site.user_id],
        ))
}

/// `GET /api/v1/agents`
async fn list(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<AgentResponse>>, ApiError> {
    let pagination = query.pagination.normalise();

    let site_filter = match non_empty(&query.site_id) {
        Some(raw) => Some(parse_uuid(&raw, "site id")?),
        None => None,
    };
    if let Some(id) = site_filter {
        // Enforces visibility even when the caller passes a site they cannot see.
        load_site_read(&state.db, id, &current).await?;
    }

    let mut condition = Condition::all();
    if let Some(raw) = non_empty(&query.delivery_candidate_for) {
        let site_id = parse_uuid(&raw, "candidate site id")?;
        let site = load_site_read(&state.db, site_id, &current).await?;
        condition = condition.add(delivery_candidates(&site));
    }
    if !current.is_admin() {
        let owned: Vec<Uuid> = site::Entity::find()
            .filter(site::Column::UserId.eq(current.id))
            .all(&state.db)
            .await?
            .into_iter()
            .map(|row| row.id)
            .collect();
        // Agents are visible to their owner, mirroring the config-push
        // visibility (`agent_visible_site_ids`): a bound agent shows under the
        // site it is bound to, and an unbound one — which serves every site of
        // its API key's user — shows to that user as well.
        let key_ids: Vec<Uuid> = api_key::Entity::find()
            .filter(api_key::Column::UserId.eq(current.id))
            .all(&state.db)
            .await?
            .into_iter()
            .map(|key| key.id)
            .collect();
        condition = condition.add(
            Condition::any()
                .add(agent::Column::SiteId.is_in(owned))
                .add(
                    Condition::all()
                        .add(agent::Column::SiteId.is_null())
                        .add(agent::Column::ApiKeyId.is_in(key_ids)),
                ),
        );
    }
    if let Some(id) = site_filter {
        use sea_orm::{ConnectionTrait, DbBackend, Statement};
        let rows = state.db.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT DISTINCT agent_id FROM panel_site_listeners WHERE site_id=$1", [id.into()])).await?;
        let assigned = rows.into_iter().map(|row| row.try_get::<Uuid>("", "agent_id"))
            .collect::<Result<Vec<_>, _>>()?;
        condition = condition.add(agent::Column::Id.is_in(assigned));
    }
    if let Some(status) = non_empty(&query.status) {
        if !agent_status::is_valid(&status) {
            return Err(ApiError::BadRequest(format!(
                "unknown agent status '{status}'"
            )));
        }
        condition = condition.add(agent::Column::Status.eq(status));
    }
    if let Some(search) = non_empty(&query.search) {
        condition = condition.add(super::common::literal_text_search(
            &[agent::Column::Hostname, agent::Column::DisplayName, agent::Column::IpAddress],
            &search,
        ));
    }

    let paginator = agent::Entity::find()
        .filter(condition)
        .order_by_desc(agent::Column::RegisteredAt)
        .order_by_asc(agent::Column::Id)
        .paginate(&state.db, pagination.limit());

    let total = paginator.num_items().await?;
    let rows = paginator.fetch_page(pagination.index()).await?;
    let mut items = enrich(&state, &current, rows).await?;
    if query.include_entries && !items.is_empty() {
        let tx = state.db.begin_with_config(Some(sea_orm::IsolationLevel::RepeatableRead), None).await?;
        let ids: Vec<_> = items.iter().map(|a| a.id).collect();
        let mut summaries = crate::grpc::node_summaries(&tx, &state.agents, &ids, (!current.is_admin()).then_some(current.id)).await?;
        tx.commit().await?;
        for item in &mut items {
            item.entry_summary = Some(summaries.remove(&item.id).unwrap_or_default());
        }
    }

    Ok(Json(Page::new(items, total, pagination)))
}

/// `GET /api/v1/agents/{agent_id}`
async fn show(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
) -> Result<Json<AgentResponse>, ApiError> {
    let id = parse_uuid(&agent_id, "agent id")?;
    let row = load_agent(&state, id, &current).await?;
    let mut items = enrich(&state, &current, vec![row]).await?;
    Ok(Json(items.remove(0)))
}

/// `PATCH /api/v1/agents/{agent_id}` — set or clear the operator label.
///
/// Only the label changes: `hostname` is the agent's identity and stays as
/// reported. An empty or missing value clears the label, so the console falls
/// back to the hostname.
async fn update(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
    Json(payload): Json<UpdateAgentRequest>,
) -> Result<Json<AgentResponse>, ApiError> {
    require_write(&current)?;
    let id = parse_uuid(&agent_id, "agent id")?;
    let row = load_agent(&state, id, &current).await?;

    let ingress = payload
        .tunnel_ingress_addr
        .as_deref()
        .map(normalise_ingress_addr)
        .transpose()?;
    let tx = state.db.begin().await?;
    let row = if payload.tags.is_some() {
        if let Some(key_id) = row.api_key_id {
            if let Some(key) = api_key::Entity::find_by_id(key_id).one(&tx).await? {
                crate::api::static_operations::lock_scope(&tx, key.user_id).await?;
            }
        }
        load_agent_from_db(&tx, id, &current).await?
    } else { row };
    let before = if payload.tags.is_some() {
        Some(crate::grpc::agent_visible_site_ids(&tx, &row).await?)
    } else { None };
    let previous_issuer = row.acme_issuer;
    let previous_tags = row.tags.clone();
    let mut active: agent::ActiveModel = row.into();
    let mut renamed = false;
    if let Some(display_name) = payload.display_name {
        let display_name = normalise_display_name(display_name)?;
        renamed = display_name.is_some();
        active.display_name = Set(display_name);
    }
    let mut ingress_changed = false;
    if let Some(ingress) = ingress {
        ingress_changed = true;
        active.tunnel_ingress_addr = Set(ingress);
    }
    let mut issuer_changed = false;
    if let Some(acme_issuer) = payload.acme_issuer {
        issuer_changed = previous_issuer != acme_issuer;
        active.acme_issuer = Set(acme_issuer);
    }
    let mut tags_changed = false;
    if let Some(tags) = payload.tags {
        let tags = normalise_tags(&tags)?;
        tags_changed = previous_tags != tags;
        active.tags = Set(tags);
    }
    let updated = active.update(&tx).await?;
    if let Some(before) = before.filter(|_| tags_changed) {
        let before: std::collections::BTreeSet<_> = before.into_iter().collect();
        let after: std::collections::BTreeSet<_> =
            crate::grpc::agent_visible_site_ids(&tx, &updated).await?.into_iter().collect();
        let changed: Vec<_> = before.symmetric_difference(&after).copied().collect();
        for site in site::Entity::find().filter(site::Column::Id.is_in(changed))
            .order_by_asc(site::Column::Id).all(&tx).await? {
            if after.contains(&site.id) {
                if site.status == crate::models::site_status::ACTIVE {
                    crate::grpc::check_agent_site(&tx, &state.agents, id, &site).await?;
                } else {
                    crate::grpc::check_large_site_targets(&tx, &state.agents, &site).await?;
                }
            }
            if super::static_operations::is_static(&site) {
                super::static_operations::record_publication(&tx, site.id, current.id).await?;
            }
        }
    }
    tx.commit().await?;

    tracing::info!(
        agent_id = %id,
        renamed,
        ingress_changed,
        issuer_changed,
        tags_changed,
        "agent updated"
    );

    // Both flags decide what the next bundle contains: the issuer scope picks
    // the ACME material, and the tags pick which tag-targeted sites the agent
    // may see. Either way the agent has to receive the new scope now.
    if issuer_changed || tags_changed {
        if let Err(err) =
            crate::grpc::repush_agent_config(&state.db, &state.agents, id).await
        {
            tracing::warn!(
                agent_id = %id,
                error = %err,
                "could not push the agent scope change"
            );
        }
    }

    // A connector dials the address recorded here, so a change has to reach
    // every connected connector now instead of on its next reconnect.
    if ingress_changed {
        crate::grpc::notify_all_tunnel_connectors(&state.db).await;
    }

    let row = load_agent(&state, id, &current).await?;
    let mut items = enrich(&state, &current, vec![row]).await?;
    Ok(Json(items.remove(0)))
}

fn validate_site_scope(scope: &str) -> Result<(), ApiError> {
    if scope == "all" || scope == "selected" {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "scope must be 'all' or 'selected'".to_string(),
        ))
    }
}

/// `PUT /api/v1/agents/{agent_id}/sites` — set the agent's site scope.
///
/// `all` keeps the historical behaviour (every site owned by the agent's API
/// key); `selected` limits the config bundle to the listed sites, which is the
/// memory win for a multi-site edge. Assignments are validated against the
/// API key owner, so an admin cannot make one tenant's agent serve another
/// tenant's site.
async fn scope_options(State(state): State<AppState>, current: AuthUser, Path(agent_id): Path<String>)
    -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let tx = state.db.begin_with_config(Some(sea_orm::IsolationLevel::RepeatableRead), None).await?;
    let agent = load_agent_from_db(&tx, parse_uuid(&agent_id, "agent id")?, &current).await?;
    let Some(key_id) = agent.api_key_id else { return Ok(Json(vec![])) };
    let mut options = site::Entity::find().filter(sea_orm::sea_query::Expr::cust_with_values(
        "EXISTS (SELECT FROM api_keys k WHERE k.id=$1 AND k.user_id=sites.user_id)", [key_id],
    ));
    if !current.is_admin() {
        options = options.filter(site::Column::UserId.eq(current.id));
    }
    let rows = options.order_by_asc(site::Column::Domain).order_by_asc(site::Column::Id).all(&tx).await?;
    let ids: Vec<_> = rows.iter().map(|site| site.id).collect();
    let mut tls = super::sites::load_tls_summaries(&tx, &ids).await?;
    // Match SSL issuer selection even when an assigned node has no current
    // listener session. Table filters must not change certificate diagnostics.
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    let mut delivery = std::collections::HashMap::new();
    if !ids.is_empty() {
        for row in tx.query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT l.site_id, bool_or(l.agent_id = $1) AS assigned,
                    bool_or(a.acme_issuer) AS has_issuer
             FROM site_delivery_nodes l JOIN agents a ON a.id=l.agent_id
             WHERE l.site_id = ANY($2) GROUP BY l.site_id",
            [agent.id.into(), ids.into()],
        )).await? {
            delivery.insert(row.try_get::<Uuid>("", "site_id")?,
                (row.try_get::<bool>("", "assigned")?, row.try_get::<bool>("", "has_issuer")?));
        }
    }
    tx.commit().await?;
    Ok(Json(rows.into_iter().map(|s| {
        let (assigned, has_issuer) = delivery.remove(&s.id).unwrap_or_default();
        serde_json::json!({
            "id":s.id, "name":s.name, "domain":s.domain, "status":s.status,
            "assigned":assigned, "has_issuer":has_issuer,
            "target_tags":s.target_tags, "tls":tls.remove(&s.id),
            "ingress_port":s.ingress_port, "ingress_protocol":s.ingress_protocol,
            "additional_ingresses":s.additional_ingresses
        })
    }).collect()))
}

async fn node_entries(State(state): State<AppState>, current: AuthUser, Path(agent_id): Path<String>,
    Query(page): Query<Pagination>) -> Result<Json<Page<crate::grpc::NodeSiteEntries>>, ApiError> {
    let id = parse_uuid(&agent_id, "agent id")?;
    load_agent(&state, id, &current).await?;
    let tx = state.db.begin_with_config(Some(sea_orm::IsolationLevel::RepeatableRead), None).await?;
    let owner = (!current.is_admin()).then_some(current.id);
    let result = crate::grpc::node_site_entries(&tx, &state.agents, id, owner, page.normalise()).await?;
    tx.commit().await?;
    Ok(Json(result))
}

async fn update_sites(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
    Json(payload): Json<UpdateSitesRequest>,
) -> Result<Json<AgentResponse>, ApiError> {
    require_write(&current)?;
    let id = parse_uuid(&agent_id, "agent id")?;
    let scope = payload.scope.trim();
    validate_site_scope(scope)?;

    let site_ids: std::collections::BTreeSet<Uuid> = if scope == "selected" {
        payload.site_ids.into_iter().collect()
    } else {
        Default::default()
    };
    // A heartbeat can update this agent after PostgreSQL establishes our snapshot.
    // Retry the entire assignment, including authorization, on a fresh snapshot.
    for attempt in 1..=3 {
        match assign_sites_once(&state, &current, id, scope, &site_ids, payload.expected.as_ref()).await {
            Err(err) if attempt < 3 && err.code() == SCOPE_WRITE_CONFLICT => continue,
            result => { result?; break; }
        }
    }

    if let Err(err) =
        crate::grpc::repush_agent_config(&state.db, &state.agents, id).await
    {
        tracing::warn!(%id, error = %err, "could not push the new site scope to the agent");
    }
    tracing::info!(
        agent_id = %id,
        scope,
        sites = site_ids.len(),
        requested_by = %current.id,
        "agent site scope updated"
    );

    let row = load_agent(&state, id, &current).await?;
    let mut items = enrich(&state, &current, vec![row]).await?;
    Ok(Json(items.remove(0)))
}

const SCOPE_WRITE_CONFLICT: &str = "agent.scope_write_conflict";

fn scope_write_error(err: sea_orm::DbErr) -> ApiError {
    if crate::api::error::database_error(&err)
        .is_some_and(|db| db.code().as_deref() == Some("40001"))
    {
        ApiError::Conflict("Agent configuration changed concurrently; retry the assignment".into())
            .with_code(SCOPE_WRITE_CONFLICT)
    } else {
        err.into()
    }
}

async fn assign_sites_once(
    state: &AppState,
    current: &AuthUser,
    id: Uuid,
    scope: &str,
    site_ids: &std::collections::BTreeSet<Uuid>,
    expected: Option<&AssignmentSnapshot>,
) -> Result<(), ApiError> {
    let txn = state
        .db
        .begin_with_config(Some(sea_orm::IsolationLevel::RepeatableRead), None)
        .await?;
    let row = load_agent_from_db(&txn, id, current).await?;
    if let Some(original) = expected {
        // Mirror enrich(), including the original single-site binding on all-scope nodes.
        let assigned = if row.site_scope == "selected" {
            use sea_orm::QuerySelect;
            agent_sites::Entity::find()
                .filter(agent_sites::Column::AgentId.eq(id))
                .select_only()
                .column(agent_sites::Column::SiteId)
                .into_tuple::<Uuid>()
                .all(&txn)
                .await?
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
        } else {
            row.site_id.into_iter().collect()
        };
        if original.site_scope != row.site_scope
            || original.site_id != row.site_id
            || original.site_ids != assigned
            || original.tags != row.tags.iter().cloned().collect::<std::collections::BTreeSet<_>>()
        {
            return Err(ApiError::Conflict(
                "The node assignment changed. Reload it before saving.".into(),
            ).with_code("agent.scope_changed"));
        }
    }
    let mut active: agent::ActiveModel = row.into();
    active.site_scope = Set(scope.to_string());
    active.site_id = Set(None);
    let updated = active.update(&txn).await.map_err(scope_write_error)?;
    agent_sites::Entity::delete_many()
        .filter(agent_sites::Column::AgentId.eq(id))
        .exec(&txn)
        .await.map_err(scope_write_error)?;
    if !site_ids.is_empty() {
        let key_id = updated.api_key_id.ok_or_else(|| {
            ApiError::BadRequest(
                "agent has no API key; cannot assign sites".into(),
            )
        })?;
        let key = api_key::Entity::find_by_id(key_id)
            .one(&txn)
            .await?
            .ok_or_else(|| {
                ApiError::BadRequest("agent API key no longer exists".into())
            })?;
        for site_id in site_ids {
            let site =
                crate::api::common::load_site(&txn, *site_id, current, false)
                    .await?;
            if site.user_id != key.user_id {
                return Err(ApiError::BadRequest(format!(
                    "agent API key does not own site {}",
                    site.domain
                )));
            }
            agent_sites::ActiveModel {
                agent_id: Set(id),
                site_id: Set(*site_id),
                created_at: Set(chrono::Utc::now()),
            }
            .insert(&txn)
            .await.map_err(scope_write_error)?;
        }
    }
    // Target tags supersede manual links in both scopes. Validate the effective
    // routes after writing the links, while failures can still roll them back.
    for site in crate::grpc::agent_site_query(&updated)
        .filter(site::Column::IngressPort.is_not_null())
        .filter(site::Column::Status.eq(crate::models::site_status::ACTIVE))
        .all(&txn).await? {
        crate::grpc::check_agent_site(&txn, &state.agents, id, &site).await?;
    }
    txn.commit().await.map_err(scope_write_error)
}

/// `GET /api/v1/agents/{agent_id}/samples` — host probe history, newest first.
///
/// Cumulative counters (network and disk totals) are returned raw; the caller
/// differences consecutive rows to obtain rates.
async fn samples(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
    Query(query): Query<SamplesQuery>,
) -> Result<Json<Page<host_sample::Model>>, ApiError> {
    let id = parse_uuid(&agent_id, "agent id")?;
    load_agent(&state, id, &current).await?;

    let pagination = query.pagination.normalise();
    let from = parse_optional_datetime(&query.from, "from")?;
    let to = parse_optional_datetime(&query.to, "to")?;

    let mut condition =
        Condition::all().add(host_sample::Column::AgentId.eq(id));
    if let Some(at) = from {
        condition = condition.add(host_sample::Column::SampledAt.gte(at));
    }
    if let Some(at) = to {
        condition = condition.add(host_sample::Column::SampledAt.lt(at));
    }

    let paginator = host_sample::Entity::find()
        .filter(condition)
        .order_by_desc(host_sample::Column::SampledAt)
        .paginate(&state.db, pagination.limit());

    let total = paginator.num_items().await?;
    let items = paginator.fetch_page(pagination.index()).await?;

    Ok(Json(Page::new(items, total, pagination)))
}

/// `DELETE /api/v1/agents/{agent_id}` — de-registers an agent.
async fn remove(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&current)?;
    let id = parse_uuid(&agent_id, "agent id")?;
    load_agent(&state, id, &current).await?;

    agent::Entity::delete_by_id(id).exec(&state.db).await?;
    state.agents.force_disconnect(&id).await;
    // The row is gone, so nothing will ever connect under this id again:
    // drop its queued commands now instead of waiting for a sweep that only
    // looks at rows which still exist (2026-10-19 review).
    state.agents.forget(&[id]).await;

    tracing::info!(agent_id = %id, requested_by = %current.id, "agent de-registered");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /api/v1/agents/{agent_id}/commands`
async fn send_command(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
    Json(payload): Json<CommandRequest>,
) -> Result<Response, ApiError> {
    require_write(&current)?;
    let id = parse_uuid(&agent_id, "agent id")?;
    let row = load_agent(&state, id, &current).await?;

    let site_id = match non_empty(&payload.site_id) {
        Some(raw) => {
            let parsed = parse_uuid(&raw, "site id")?;
            load_site_read(&state.db, parsed, &current).await?;
            Some(parsed)
        },
        None => None,
    };

    let delivered = if payload.command == "reload" {
        use crate::grpc::ManualDelivery;
        match crate::grpc::manual_agent_sync(&state, &row).await? {
            ManualDelivery::Accepted => true,
            ManualDelivery::Offline => return Err(ApiError::Conflict("agent is offline; reconnect before syncing".into())),
            ManualDelivery::Busy | ManualDelivery::BuildLegacy(_) => return Err(ApiError::ServiceUnavailable("agent stream busy or changed; retry sync".into())),
        }
    } else {
        state.agents.send_command(&id, build_command(&payload, site_id)?).await
    };

    tracing::info!(
        agent_id = %id,
        command = %payload.command,
        delivered,
        requested_by = %current.id,
        "command issued to agent"
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "agent_id": id,
            "command": payload.command,
            "delivered": delivered,
            "queued": !delivered,
        })),
    )
        .into_response())
}

/// `POST /api/v1/agents/flush-logs`
///
/// Asks every connected agent to flush its in-memory log buffer now. Offline
/// agents are counted but not queued: replaying "flush" after a reconnect has
/// no value and would only occupy a pending-command slot.
async fn flush_logs(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_write(&current)?;

    let payload = CommandRequest {
        command: "flush_logs".to_string(),
        site_id: None,
        ip_addresses: Vec::new(),
        urls: Vec::new(),
        tags: Vec::new(),
        duration_seconds: None,
        reason: Some("requested from the log page".to_string()),
        graceful: true,
    };

    let connected = state.agents.snapshot().await;
    let mut delivered = 0usize;
    for agent in &connected {
        let command = build_command(&payload, None)?;
        if state.agents.send_command_now(&agent.id, command).await {
            delivered += 1;
        }
    }

    let registered = agent::Entity::find().count(&state.db).await? as usize;
    let offline = registered.saturating_sub(connected.len());
    tracing::info!(
        delivered,
        offline,
        requested_by = %current.email,
        "log flush broadcast"
    );

    Ok(Json(serde_json::json!({
        "delivered": delivered,
        "offline": offline,
    })))
}

/// Loads an agent and checks that `current` may see it.
pub async fn load_agent(
    state: &AppState,
    id: Uuid,
    current: &AuthUser,
) -> Result<agent::Model, ApiError> {
    load_agent_from_db(&state.db, id, current).await
}

async fn load_agent_from_db(
    db: &impl sea_orm::ConnectionTrait,
    id: Uuid,
    current: &AuthUser,
) -> Result<agent::Model, ApiError> {
    let row = agent::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("agent {id} not found")))?;

    if !current.is_admin() {
        if let Some(site_id) = row.site_id {
            // `load_site_read` hides sites owned by somebody else behind a 404.
            crate::api::common::load_site(db, site_id, current, false).await?;
        } else {
            // An unbound agent serves every site of its API key's owner —
            // visible only to that owner (mirrors `agent_visible_site_ids`).
            let owned_by_caller = match row.api_key_id {
                Some(key_id) => api_key::Entity::find_by_id(key_id)
                    .one(db)
                    .await?
                    .map(|key| key.user_id == current.id)
                    .unwrap_or(false),
                None => false,
            };
            if !owned_by_caller {
                return Err(ApiError::NotFound(format!(
                    "agent {id} not found"
                )));
            }
        }
    }
    Ok(row)
}

/// Attaches live connection state and site domain to agent rows.
async fn enrich(
    state: &AppState,
    current: &AuthUser,
    rows: Vec<agent::Model>,
) -> Result<Vec<AgentResponse>, ApiError> {
    let agent_ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let assignments: std::collections::HashMap<Uuid, Vec<Uuid>> =
        if agent_ids.is_empty() {
            Default::default()
        } else {
            let mut map: std::collections::HashMap<Uuid, Vec<Uuid>> =
                Default::default();
            for row in agent_sites::Entity::find()
                .filter(agent_sites::Column::AgentId.is_in(agent_ids))
                .all(&state.db)
                .await?
            {
                map.entry(row.agent_id).or_default().push(row.site_id);
            }
            map
        };

    let domains: std::collections::HashMap<Uuid, String> = {
        let mut ids: Vec<Uuid> =
            rows.iter().filter_map(|row| row.site_id).collect();
        for assigned in assignments.values() {
            ids.extend(assigned.iter().copied());
        }
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            Default::default()
        } else {
            // Avoid disclosing stale cross-owner assignments in inventory.
            let mut query = site::Entity::find().filter(site::Column::Id.is_in(ids));
            if !current.is_admin() {
                query = query.filter(site::Column::UserId.eq(current.id));
            }
            query.all(&state.db)
                .await?
                .into_iter()
                .map(|row| (row.id, row.domain))
                .collect()
        }
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let connected = state.agents.is_connected(&row.id).await;
        let mut site_ids = if row.site_scope == "selected" {
            assignments.get(&row.id).cloned().unwrap_or_default()
        } else {
            row.site_id.into_iter().collect()
        };
        if !current.is_admin() {
            site_ids.retain(|id| domains.contains_key(id));
        }
        let site_domains: Vec<String> = site_ids
            .iter()
            .filter_map(|id| domains.get(id).cloned())
            .collect();
        let mut manual_sync = state.agents.manual_receipt(row.id).await;
        if let Some(receipt) = manual_sync.as_mut().filter(|_| !current.is_admin()) {
            let mut visible = Vec::new();
            for (id, code) in receipt.failures.drain(..) {
                if load_site_read(&state.db, id, current).await.is_ok() {
                    visible.push((id, code));
                }
            }
            receipt.failures = visible;
        }
        let expected_config_hash = state.agents.config_target(row.id).await;
        let config_in_sync = expected_config_hash
            .as_deref()
            .is_none_or(|target| row.config_hash.as_deref() == Some(target));
        out.push(AgentResponse {
            id: row.id,
            site_domain: row.site_id.and_then(|id| domains.get(&id).cloned()),
            site_id: row.site_id.filter(|id| current.is_admin() || domains.contains_key(id)),
            site_scope: row.site_scope.clone(),
            acme_issuer: row.acme_issuer,
            tags: row.tags.clone(),
            site_ids,
            site_domains,
            entry_summary: None,
            name: row
                .display_name
                .clone()
                .unwrap_or_else(|| row.hostname.clone()),
            display_name: row.display_name,
            hostname: row.hostname,
            ip_address: row.ip_address,
            public_ip: row.public_ip,
            private_ip: row.private_ip,
            peer_ip: row.peer_ip,
            peer_ip_seen_at: row.peer_ip_seen_at,
            version: row.version,
            os_info: row.os_info,
            cpu_cores: row.cpu_cores,
            memory_bytes: row.memory_bytes,
            total_memory_bytes: row.total_memory_bytes,
            used_memory_bytes: row.used_memory_bytes,
            process_rss_bytes: row.process_rss_bytes,
            status: row.status,
            status_reason: state.agents.apply_error(&row.id).await,
            logs_dropped: state.agents.log_drops(&row.id).await,
            api_key_id: row.api_key_id,
            config_hash: row.config_hash,
            expected_config_hash,
            config_in_sync,
            last_heartbeat: row.last_heartbeat,
            last_seen: row.last_heartbeat,
            last_config_sync_at: row.last_config_sync_at,
            manual_sync,
            last_policy_sync_at: row.last_policy_sync_at,
            registered_at: row.registered_at,
            connected,
            pending_commands: state.agents.pending_count(&row.id).await,
            grpc_tls: state.config.grpc_tls_enabled(),
            tunnel_ingress_addr: row.tunnel_ingress_addr,
            tunnel_listener_addr: row.tunnel_listener_addr,
            tunnel_cert_sha256: row.tunnel_cert_sha256,
            tunnel_listener_error: row.tunnel_listener_error,
        });
    }
    Ok(out)
}

/// Bounds the `block_ip` duration (D12).
///
/// `None` and `0` both mean "permanent" in the protocol; a negative value used
/// to reach the agent as-is, and an absurdly large one pinned a block for
/// centuries. The value is rejected rather than clamped so a caller never gets
/// a silently different block lifetime than it asked for.
fn validate_block_duration(duration: Option<i64>) -> Result<i64, ApiError> {
    let duration = duration.unwrap_or(0);
    if !(0..=MAX_BLOCK_DURATION_SECONDS).contains(&duration) {
        return Err(ApiError::BadRequest(format!(
            "duration_seconds must be between 0 (permanent) and \
             {MAX_BLOCK_DURATION_SECONDS} (one year), got {duration}"
        )));
    }
    Ok(duration)
}

/// Bounds the url and tag selectors of a `purge_cache` command (D12).
///
/// The list is copied into one command per agent, so an unbounded list is
/// amplified by the fleet size. Blank entries are dropped (same tolerance as
/// `POST /cache/purge`), and the count and per-entry length are capped.
fn validate_purge_selectors(
    urls: &[String],
    tags: &[String],
) -> Result<(Vec<String>, Vec<String>), ApiError> {
    let clean = |items: &[String]| -> Vec<String> {
        items
            .iter()
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    };
    let urls = clean(urls);
    let tags = clean(tags);

    if urls.len() > MAX_PURGE_URLS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_PURGE_URLS} urls can be purged in one command"
        )));
    }
    if tags.len() > MAX_PURGE_TAGS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_PURGE_TAGS} tags can be purged in one command"
        )));
    }
    for item in urls.iter().chain(tags.iter()) {
        if item.len() > MAX_PURGE_SELECTOR_LEN {
            return Err(ApiError::BadRequest(format!(
                "a url or tag may be at most {MAX_PURGE_SELECTOR_LEN} \
                 characters, got {}",
                item.len()
            )));
        }
    }
    Ok((urls, tags))
}

/// Turns a dashboard command request into the protocol message.
pub fn build_command(
    payload: &CommandRequest,
    site_id: Option<Uuid>,
) -> Result<ServerCommand, ApiError> {
    let site = site_id.map(|id| id.to_string()).unwrap_or_default();
    let (kind, body) = match payload.command.as_str() {
        "restart" => (
            command_type::RESTART_AGENT,
            Some(server_command_payload::RestartAgent(RestartAgentCommand {
                reason: payload.reason.clone().unwrap_or_else(|| "requested from dashboard".to_string()),
                graceful: payload.graceful,
            })),
        ),
        "reload" => (command_type::CONFIG_RELOAD, None),
        "flush_logs" => (
            command_type::FLUSH_LOGS,
            Some(server_command_payload::FlushLogs(FlushLogsCommand {
                reason: payload
                    .reason
                    .clone()
                    .unwrap_or_else(|| "requested from dashboard".to_string()),
            })),
        ),
        "purge_cache" => {
            let (urls, tags) =
                validate_purge_selectors(&payload.urls, &payload.tags)?;
            (
                command_type::PURGE_CACHE,
                Some(server_command_payload::PurgeCache(PurgeCacheCommand {
                    site_id: site.clone(),
                    urls,
                    tags,
                })),
            )
        },
        "block_ip" => {
            if payload.ip_addresses.is_empty() {
                return Err(ApiError::BadRequest(
                    "ip_addresses must not be empty".to_string(),
                ));
            }
            // Reuse the manual-block guard: every entry goes through the
            // same /16 (v4) and /32 (v6) ceiling as `POST /blocked-ips/block`,
            // so a command can never blanket-ban `0.0.0.0/0`, and each entry
            // is written back in its normalised (host bits truncated,
            // mapped-v6 collapsed) form so agents key on one canonical
            // string.
            let normalized: Vec<String> = payload
                .ip_addresses
                .iter()
                .map(|raw| {
                    crate::api::blocked_ips::parse_block_target(raw)
                        .map(|target| target.as_stored())
                })
                .collect::<Result<_, _>>()?;
            (
                command_type::BLOCK_IP,
                Some(server_command_payload::BlockIp(BlockIpCommand {
                    site_id: site.clone(),
                    ip_addresses: normalized,
                    duration_seconds: validate_block_duration(
                        payload.duration_seconds,
                    )?,
                    reason: payload
                        .reason
                        .clone()
                        .unwrap_or_else(|| "blocked from dashboard".to_string()),
                })),
            )
        }
        "unblock_ip" => {
            if payload.ip_addresses.is_empty() {
                return Err(ApiError::BadRequest(
                    "ip_addresses must not be empty".to_string(),
                ));
            }
            // No width guard here — unblocking must never be stricter than
            // blocking — but the same normalisation, so the key matches the
            // one the block was stored under and the agent's exact removal
            // hits.
            let normalized: Vec<String> = payload
                .ip_addresses
                .iter()
                .map(|raw| crate::api::blocked_ips::parse_unblock_target(raw))
                .collect::<Result<_, _>>()?;
            (
                command_type::UNBLOCK_IP,
                Some(server_command_payload::UnblockIp(
                    pingwaf_proto::control_plane::UnblockIpCommand {
                        site_id: site.clone(),
                        ip_addresses: normalized,
                    },
                )),
            )
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "unknown command '{other}'; expected restart, reload, purge_cache, block_ip, \
                 unblock_ip or flush_logs"
            )))
        }
    };

    Ok(ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        r#type: kind,
        issued_at: now_timestamp(),
        payload: body,
    })
}

/// The generated `oneof payload` module of `ServerCommand`.
mod server_command_payload {
    pub use pingwaf_proto::control_plane::server_command::Payload::{
        BlockIp, FlushLogs, PurgeCache, RestartAgent, UnblockIp,
    };
}

/// Filters a site scope for the log endpoints, shared with [`crate::api::logs`].
pub fn resolve_site_scope(
    requested: &Option<String>,
    current: &AuthUser,
) -> Result<Option<Uuid>, ApiError> {
    let parsed = match non_empty(requested) {
        Some(raw) => Some(parse_uuid(&raw, "site id")?),
        None => None,
    };
    scope_site(parsed, current)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[tokio::test]
    #[ignore = "requires an empty disposable PostgreSQL database"]
    async fn tagged_delivery_respects_binding_owner_receipts_and_tokens_postgres() {
        use crate::api::static_operations::{scope_token, site_token};
        use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
        use sea_orm_migration::MigratorTrait;

        let db = Database::connect(std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap()).await.unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let prior_operation = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let other = Uuid::new_v4();
        let key = Uuid::new_v4();
        let foreign_key = Uuid::new_v4();
        let tagged = Uuid::new_v4();
        let legacy = Uuid::new_v4();
        let chosen = Uuid::new_v4();
        let automatic = Uuid::new_v4();
        let bound = Uuid::new_v4();
        let foreign = Uuid::new_v4();
        db.execute_unprepared(&format!(r#"
            INSERT INTO users(id,email,password_hash,created_at,updated_at)
            VALUES ('{owner}','local@example.test','unused',now(),now()),('{other}','other@example.test','unused',now(),now());
            INSERT INTO api_keys(id,user_id,name,key_hash,key_prefix,created_at)
            VALUES ('{key}','{owner}','local','local-hash','local',now()),('{foreign_key}','{other}','other','other-hash','other',now());
            INSERT INTO sites(id,user_id,name,domain,status,ingress_port,ingress_protocol,site_handler,target_tags,created_at,updated_at)
            VALUES ('{tagged}','{owner}','tagged','tags.example.test','paused',18082,'http',
                    jsonb_build_object('kind','zip','digest',repeat('a',64)),ARRAY['west'],now(),now()),
                   ('{legacy}','{owner}','legacy','legacy.example.test','paused',NULL,NULL,NULL,'{{}}',now(),now());
            INSERT INTO agents(id,api_key_id,hostname,ip_address,site_scope,site_id,tags,registered_at)
            VALUES ('{chosen}','{key}','chosen','127.0.0.1','selected',NULL,ARRAY['west'],now()),
                   ('{automatic}','{key}','automatic','127.0.0.2','all',NULL,ARRAY['east'],now()),
                   ('{bound}','{key}','bound','127.0.0.3','all','{legacy}',ARRAY['west'],now()),
                   ('{foreign}','{foreign_key}','other-owner','127.0.0.4','all',NULL,ARRAY['west'],now());
            INSERT INTO agent_sites(agent_id,site_id,created_at) VALUES ('{chosen}','{legacy}',now());
            INSERT INTO static_site_operations(id,site_id,actor_id,domain,kind,desired_revision)
            VALUES ('{prior_operation}','{tagged}','{owner}','tags.example.test','publish','old');
            INSERT INTO static_operation_targets(operation_id,node_id,name,entries,state)
            VALUES ('{prior_operation}','{chosen}','chosen','[]','pending');
            INSERT INTO managed_config_generations(agent_id,session_id,generation) VALUES ('{chosen}',gen_random_uuid(),1);
        "#)).await.unwrap();
        let query = |statement: String| Statement::from_string(DbBackend::Postgres, statement);
        for view in ["site_delivery_nodes", "static_site_target_nodes", "panel_site_listeners"] {
            let rows = db.query_all_raw(query(format!("SELECT DISTINCT agent_id FROM {view} WHERE site_id='{tagged}'"))).await.unwrap();
            assert_eq!(rows.len(), 1, "{view}");
            assert_eq!(rows[0].try_get::<Uuid>("","agent_id").unwrap(), chosen);
        }
        let chosen_row = agent::Entity::find_by_id(chosen).one(&db).await.unwrap().unwrap();
        let mut visible = crate::grpc::agent_visible_site_ids(&db, &chosen_row).await.unwrap();
        visible.sort();
        let mut expected = vec![tagged,legacy];
        expected.sort();
        assert_eq!(visible, expected);
        let token = site_token(&db, tagged).await.unwrap();
        let creation_token = scope_token(&db,owner).await.unwrap();
        let state = AppState::new(db.clone(), Default::default(), crate::grpc::AgentRegistry::new());
        let admin = AuthUser::new(owner, "local@example.test", "admin");
        let viewer = AuthUser::new(other, "other@example.test", "viewer");
        let hidden = enrich(&state, &viewer, vec![chosen_row.clone()]).await.unwrap();
        assert!(hidden[0].site_ids.is_empty() && hidden[0].site_domains.is_empty());
        let shown = enrich(&state, &admin, vec![chosen_row]).await.unwrap();
        assert!(shown[0].site_ids.contains(&legacy));
        // An offline node cannot host this active custom listener. A latent
        // assignment on a tag mismatch may be retained, but lifting a legacy
        // binding would activate it and must fail without losing the binding.
        db.execute_unprepared(&format!("UPDATE sites SET status='active' WHERE id='{tagged}'")).await.unwrap();
        let links = std::collections::BTreeSet::from([tagged]);
        assign_sites_once(&state, &admin, automatic, "selected", &links, None).await.unwrap();
        let empty = std::collections::BTreeSet::new();
        let rejected = assign_sites_once(&state, &admin, bound, "selected", &empty, None).await;
        assert_eq!(rejected.unwrap_err().code(), "site.ingress_unavailable");
        let unchanged = agent::Entity::find_by_id(bound).one(&db).await.unwrap().unwrap();
        assert_eq!(unchanged.site_id, Some(legacy));
        assert_eq!(unchanged.site_scope, "all");
        db.execute_unprepared(&format!("UPDATE sites SET status='paused' WHERE id='{tagged}'")).await.unwrap();
        assign_sites_once(&state, &admin, automatic, "all", &empty, None).await.unwrap();
        let patch = serde_json::from_value(serde_json::json!({"tags":["east"]})).unwrap();
        let updated = update(State(state), admin, Path(chosen.to_string()), Json(patch)).await.unwrap();
        assert_eq!(updated.tags, ["east"]);
        let receipt = db.query_one_raw(query(format!("SELECT state FROM static_operation_targets WHERE operation_id='{prior_operation}'")))
            .await.unwrap().unwrap().try_get::<String>("","state").unwrap();
        assert_eq!(receipt, "superseded");
        assert!(crate::grpc::agents_serving_site(&db, tagged).await.unwrap().is_empty());
        assert_ne!(site_token(&db,tagged).await.unwrap(),token);
        assert_ne!(scope_token(&db,owner).await.unwrap(),creation_token);
        db.execute_unprepared(&format!("UPDATE sites SET target_tags=ARRAY['east'] WHERE id='{tagged}'")).await.unwrap();
        let mut actual = crate::grpc::agents_serving_site(&db,tagged).await.unwrap();
        actual.sort();
        let mut expected = vec![automatic,chosen];
        expected.sort();
        assert_eq!(actual,expected);
        db.execute_unprepared(&format!("UPDATE api_keys SET expires_at=now()-interval '1 second' WHERE id='{key}'")).await.unwrap();
        assert!(crate::grpc::agents_serving_site(&db,tagged).await.unwrap().is_empty());
        crate::migration::Migrator::down(&db, Some(1)).await.unwrap();
        crate::migration::Migrator::up(&db, Some(1)).await.unwrap();
        assert!(crate::grpc::agents_serving_site(&db,tagged).await.unwrap().is_empty());
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database"]
    async fn delivery_candidate_key_owner_and_legacy_binding_postgres() {
        use sea_orm::{ConnectionTrait, QuerySelect};
        use sea_orm_migration::MigratorTrait;
        let db = sea_orm::Database::connect(std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap()).await.unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let tx = db.begin().await.unwrap();
        let [owner, other, target, sibling, good, foreign, expired, limited, offline, bound] =
            std::array::from_fn(|_| Uuid::new_v4());
        tx.execute_unprepared(&format!("
            INSERT INTO users(id,email,password_hash,role,created_at,updated_at) VALUES
                ('{owner}','{owner}@test.invalid','fixture','admin',now(),now()),
                ('{other}','{other}@test.invalid','fixture','viewer',now(),now());
            INSERT INTO sites(id,user_id,name,domain,created_at,updated_at) VALUES
                ('{target}','{owner}','candidate','{target}.test',now(),now()),
                ('{sibling}','{owner}','sibling','{sibling}.test',now(),now());
            INSERT INTO api_keys(id,user_id,name,key_prefix,key_hash,permissions,created_at,expires_at) VALUES
                ('{good}','{owner}','candidate','test','{good}',ARRAY['agent'],now(),NULL),
                ('{foreign}','{other}','foreign','test','{foreign}',ARRAY['agent'],now(),NULL),
                ('{expired}','{owner}','expired','test','{expired}',ARRAY['agent'],now(),now()),
                ('{limited}','{owner}','read','test','{limited}',ARRAY['read'],now(),NULL);
            INSERT INTO agents(id,api_key_id,site_id,site_scope,hostname,ip_address,registered_at,status) VALUES
                ('{offline}','{good}',NULL,'selected','unassigned','127.0.0.1',now(),'offline'),
                ('{bound}','{good}','{target}','all','target','127.0.0.1',now(),'offline'),
                (gen_random_uuid(),'{good}','{sibling}','all','sibling','127.0.0.1',now(),'offline'),
                (gen_random_uuid(),'{foreign}',NULL,'all','foreign','127.0.0.1',now(),'offline'),
                (gen_random_uuid(),'{expired}',NULL,'all','expired','127.0.0.1',now(),'offline'),
                (gen_random_uuid(),'{limited}',NULL,'all','read','127.0.0.1',now(),'offline');
        ")).await.unwrap();
        let site = site::Entity::find_by_id(target).one(&tx).await.unwrap().unwrap();
        let ids = agent::Entity::find().filter(delivery_candidates(&site))
            .select_only().column(agent::Column::Id).into_tuple::<Uuid>().all(&tx).await.unwrap();
        assert_eq!(ids.into_iter().collect::<std::collections::BTreeSet<_>>(), [offline, bound].into());
        let viewer = AuthUser::new(other, "other@test.invalid", "viewer");
        assert!(matches!(load_site_read(&tx, target, &viewer).await, Err(ApiError::NotFound(_))));
        tx.rollback().await.unwrap();
    }

    fn request(command: &str) -> CommandRequest {
        CommandRequest {
            command: command.to_string(),
            site_id: None,
            ip_addresses: Vec::new(),
            urls: Vec::new(),
            tags: Vec::new(),
            duration_seconds: None,
            reason: None,
            graceful: true,
        }
    }

    /// The enrollment key on the edge should only grant agent permission.
    /// A `read` bit here used to turn the data-plane credential into a console
    /// read grant through `/mcp` (see `mcp::auth::key_principal`).
    #[test]
    fn enroll_key_has_only_agent_permission() {
        assert_eq!(
            vec![permission::AGENT.to_string()],
            enroll_key_permissions()
        );
        // Not empty either: `key_allows_agent` treats an empty permission set
        // as an agent key, but an explicit `agent` is what the mint writes.
        assert!(!enroll_key_permissions().is_empty());
    }

    #[test]
    fn site_scope_accepts_only_all_or_selected() {
        assert!(validate_site_scope("all").is_ok());
        assert!(validate_site_scope("selected").is_ok());
        assert!(validate_site_scope("some").is_err());
        assert!(validate_site_scope("").is_err());
    }

    #[test]
    fn known_commands_build_messages() {
        let site = Uuid::new_v4();
        let command = build_command(&request("restart"), Some(site)).unwrap();
        assert_eq!(command.r#type, command_type::RESTART_AGENT);
        assert!(!command.command_id.is_empty());

        let command = build_command(&request("reload"), None).unwrap();
        assert_eq!(command.r#type, command_type::CONFIG_RELOAD);
        assert!(command.payload.is_none());
    }

    #[test]
    fn ip_commands_require_addresses() {
        assert!(build_command(&request("block_ip"), None).is_err());
        assert!(build_command(&request("unblock_ip"), None).is_err());

        let mut with_ips = request("block_ip");
        with_ips.ip_addresses = vec!["10.0.0.1".to_string()];
        let command = build_command(&with_ips, None).unwrap();
        assert_eq!(command.r#type, command_type::BLOCK_IP);
    }

    #[test]
    fn unknown_commands_are_rejected() {
        assert!(build_command(&request("self-destruct"), None).is_err());
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn tunnel_pairing_scheme_follows_the_browser() {
        // A trusted TLS-terminating proxy is authoritative about the scheme.
        assert_eq!(
            request_scheme(
                &headers(&[("x-forwarded-proto", "https")]),
                false,
                true
            ),
            "https"
        );
        // A proxy chain reports the client-facing scheme first.
        assert_eq!(
            request_scheme(
                &headers(&[("x-forwarded-proto", "https, http")]),
                false,
                true
            ),
            "https"
        );
        // Header values are case-insensitive, like the tokens they carry.
        assert_eq!(
            request_scheme(
                &headers(&[("x-forwarded-proto", "HTTPS")]),
                false,
                true
            ),
            "https"
        );
        // Without the trust opt-in the same header must not be believed.
        assert_eq!(
            request_scheme(
                &headers(&[("x-forwarded-proto", "https")]),
                false,
                false
            ),
            "http"
        );
        // The console page the operator is looking at decides even when the
        // forwarded header is not trusted — a proxy may not set it at all.
        assert_eq!(
            request_scheme(
                &headers(&[("referer", "https://waf.example.com:9080/agents")]),
                false,
                false
            ),
            "https"
        );
        assert_eq!(
            request_scheme(
                &headers(&[("referer", "http://10.0.0.5:9080/agents")]),
                false,
                true
            ),
            "http"
        );
        // Junk in a header is ignored instead of being echoed into the command.
        assert_eq!(
            request_scheme(
                &headers(&[
                    ("x-forwarded-proto", "ftp"),
                    ("referer", "https://waf.example.com/")
                ]),
                false,
                true
            ),
            "https"
        );
        assert_eq!(
            request_scheme(&headers(&[("referer", "not a url")]), false, true),
            "http"
        );
        // Nothing usable: fall back to whether this listener serves TLS.
        assert_eq!(request_scheme(&HeaderMap::new(), true, false), "https");
        assert_eq!(request_scheme(&HeaderMap::new(), false, false), "http");
    }

    fn ips(command: &str, addresses: &[&str]) -> CommandRequest {
        let mut req = request(command);
        req.ip_addresses = addresses.iter().map(|s| s.to_string()).collect();
        req
    }

    fn block_payload(req: &CommandRequest) -> Vec<String> {
        match build_command(req, None).unwrap().payload.unwrap() {
            server_command_payload::BlockIp(cmd) => cmd.ip_addresses,
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    fn unblock_payload(req: &CommandRequest) -> Vec<String> {
        match build_command(req, None).unwrap().payload.unwrap() {
            server_command_payload::UnblockIp(cmd) => cmd.ip_addresses,
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[test]
    fn block_ip_rejects_cidrs_wider_than_the_manual_block_guard() {
        for raw in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/8",
            "2001:db8::/16",
            // /96 v6 numerically covers the whole IPv4-mapped space; it is
            // the mapped spelling of 0.0.0.0/0 and must hit the same guard.
            "::ffff:0:0/96",
        ] {
            let err = build_command(&ips("block_ip", &[raw]), None)
                .err()
                .unwrap_or_else(|| panic!("{raw} must be rejected"));
            assert!(err.to_string().contains("too broad"), "{raw}: {err}");
        }
    }

    #[test]
    fn block_ip_normalises_targets_like_the_manual_block_path() {
        assert_eq!(
            block_payload(&ips("block_ip", &["203.0.113.99/24"])),
            vec!["203.0.113.0/24".to_string()]
        );
        assert_eq!(
            block_payload(&ips("block_ip", &[" 203.0.113.7 "])),
            vec!["203.0.113.7".to_string()]
        );
        assert_eq!(
            block_payload(&ips(
                "block_ip",
                &["::ffff:203.0.113.0/120", "2001:db8::/32"]
            )),
            vec!["203.0.113.0/24".to_string(), "2001:db8::/32".to_string()]
        );
        // /104 on a mapped address maps to a v4 /8 — beyond the v4 ceiling.
        assert!(build_command(
            &ips("block_ip", &["::ffff:10.0.0.0/104"]),
            None
        )
        .is_err());
    }

    fn purge_payload(req: &CommandRequest) -> PurgeCacheCommand {
        match build_command(req, None).unwrap().payload.unwrap() {
            server_command_payload::PurgeCache(cmd) => cmd,
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    fn block_duration(req: &CommandRequest) -> i64 {
        match build_command(req, None).unwrap().payload.unwrap() {
            server_command_payload::BlockIp(cmd) => cmd.duration_seconds,
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    /// D12: a negative duration used to reach the agent verbatim, and an
    /// absurd one pinned a block for centuries. `0` stays "permanent".
    #[test]
    fn block_ip_duration_is_bounded() {
        let mut req = ips("block_ip", &["203.0.113.7"]);

        req.duration_seconds = None;
        assert_eq!(block_duration(&req), 0, "absent means permanent");
        req.duration_seconds = Some(0);
        assert_eq!(block_duration(&req), 0, "zero means permanent");
        req.duration_seconds = Some(3600);
        assert_eq!(block_duration(&req), 3600);
        req.duration_seconds = Some(MAX_BLOCK_DURATION_SECONDS);
        assert_eq!(block_duration(&req), MAX_BLOCK_DURATION_SECONDS);

        for bad in [-1, -86_400, MAX_BLOCK_DURATION_SECONDS + 1, i64::MAX] {
            let mut req = ips("block_ip", &["203.0.113.7"]);
            req.duration_seconds = Some(bad);
            match build_command(&req, None) {
                Err(ApiError::BadRequest(message)) => {
                    assert!(
                        message.contains("duration_seconds"),
                        "{bad}: {message}"
                    );
                },
                other => panic!("{bad} must be refused, got {other:?}"),
            }
        }
    }

    /// D12: the url/tag lists are copied into one command per agent, so an
    /// unbounded list is amplified by the fleet. Blank entries are dropped,
    /// matching `POST /cache/purge`.
    #[test]
    fn purge_cache_selectors_are_bounded() {
        let mut req = request("purge_cache");
        req.urls = vec![" /a ".into(), "".into(), "/b".into()];
        req.tags = vec![" tag1 ".into()];
        let cmd = purge_payload(&req);
        assert_eq!(cmd.urls, vec!["/a".to_string(), "/b".to_string()]);
        assert_eq!(cmd.tags, vec!["tag1".to_string()]);

        let mut overflow = request("purge_cache");
        overflow.urls =
            (0..=MAX_PURGE_URLS).map(|_| "/x".to_string()).collect();
        assert!(matches!(
            build_command(&overflow, None),
            Err(ApiError::BadRequest(_))
        ));

        let mut too_many_tags = request("purge_cache");
        too_many_tags.tags =
            (0..=MAX_PURGE_TAGS).map(|i| format!("t{i}")).collect();
        assert!(matches!(
            build_command(&too_many_tags, None),
            Err(ApiError::BadRequest(_))
        ));

        let mut long_url = request("purge_cache");
        long_url.urls = vec!["a".repeat(MAX_PURGE_SELECTOR_LEN + 1)];
        assert!(matches!(
            build_command(&long_url, None),
            Err(ApiError::BadRequest(_))
        ));

        // Exactly at the limits is still accepted.
        let mut at_limit = request("purge_cache");
        at_limit.urls = vec!["a".repeat(MAX_PURGE_SELECTOR_LEN)];
        at_limit.tags = (0..MAX_PURGE_TAGS).map(|i| format!("t{i}")).collect();
        assert!(build_command(&at_limit, None).is_ok());
    }

    #[test]
    fn unblock_ip_is_normalised_but_not_width_guarded() {
        // Same normalisation as blocking, so the exact key matches.
        assert_eq!(
            unblock_payload(&ips(
                "unblock_ip",
                &["203.0.113.99/24", "::ffff:203.0.113.5"]
            )),
            vec!["203.0.113.0/24".to_string(), "203.0.113.5".to_string()]
        );
        // Invalid input is still rejected.
        assert!(build_command(&ips("unblock_ip", &["nonsense"]), None).is_err());
    }

    #[test]
    fn display_names_are_trimmed_and_bounded() {
        assert_eq!(normalise_display_name(None).unwrap(), None);
        assert_eq!(
            normalise_display_name(Some("   ".to_string())).unwrap(),
            None
        );
        assert_eq!(
            normalise_display_name(Some("  edge-hk-01  ".to_string())).unwrap(),
            Some("edge-hk-01".to_string())
        );
        // Exactly at the limit is accepted; one more is refused.
        let at_limit = "a".repeat(MAX_DISPLAY_NAME_LEN);
        assert_eq!(
            normalise_display_name(Some(at_limit)).unwrap(),
            Some("a".repeat(MAX_DISPLAY_NAME_LEN))
        );
        assert!(matches!(
            normalise_display_name(Some("a".repeat(MAX_DISPLAY_NAME_LEN + 1))),
            Err(ApiError::BadRequest(_))
        ));
        // Control characters would break the table and the access log.
        assert!(matches!(
            normalise_display_name(Some("edge\nhk".to_string())),
            Err(ApiError::BadRequest(_))
        ));
    }

    /* ── Enrollment command: the address, the certificate, the flags ──── */

    fn endpoint(url: &str) -> ControlPlaneEndpoint {
        parse_server_url(url).expect("valid control-plane address")
    }

    #[test]
    fn server_url_accepts_only_a_bare_endpoint() {
        assert_eq!(
            endpoint("https://waf.example.com:9090"),
            ControlPlaneEndpoint {
                url: "https://waf.example.com:9090".to_string(),
                host: "waf.example.com".to_string(),
            }
        );
        // A missing port gets the gRPC default; the host is lower-cased for
        // comparison but the command keeps a usable spelling.
        assert_eq!(
            endpoint("https://WAF.Example.com").url,
            "https://WAF.Example.com:9090"
        );
        assert_eq!(endpoint("https://WAF.Example.com").host, "waf.example.com");
        assert_eq!(
            endpoint("http://10.0.0.1:9091").url,
            "http://10.0.0.1:9091"
        );
        assert_eq!(
            endpoint("https://[2001:db8::1]:9090").url,
            "https://[2001:db8::1]:9090"
        );
        assert_eq!(endpoint("https://[2001:db8::1]").host, "2001:db8::1");
        assert_eq!(endpoint("https://[::1]").url, "https://[::1]:9090");
    }

    #[test]
    fn server_url_rejects_anything_that_could_change_the_command() {
        for raw in [
            "",
            "waf.example.com:9090",
            "ftp://waf.example.com",
            "https://waf.example.com:9090; rm -rf /",
            "https://waf.example.com:9090 && id",
            "https://waf.example.com:9090 | tee /tmp/x",
            "https://waf.example.com:9090 `id`",
            "https://waf.example.com:9090 $(id)",
            "https://waf.example.com:9090\nwhoami",
            "https://user:pass@waf.example.com:9090",
            "https://waf.example.com:9090/api",
            "https://waf.example.com:9090?x=1",
            "https://waf.example.com:9090#frag",
            "https://waf.example.com:0",
            "https://waf.example.com:70000",
            "https://waf.example.com:abc",
            "https://waf..example.com",
            "https://.example.com",
            "https://-example.com",
            "https://[::1",
            "https://[zzzz]",
            "https://[1234]",
            "https://[fe80:::1]",
            "https://[1:2:3:4:5:6:7:8:9]",
            "https://[::ffff:500.0.0.1]",
            "https://a.-example.org",
            "https://a-.example.org",
            "https://127.0.0.300",
            "https://example.org\n",
        ] {
            assert!(parse_server_url(raw).is_err(), "must reject {raw:?}");
        }
    }

    #[test]
    fn a_san_matches_a_hostname_or_the_same_ip() {
        let sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "pingwaf".to_string(),
            "waf.example.com".to_string(),
        ];
        assert!(san_covers_host(&sans, "waf.example.com"));
        assert!(san_covers_host(&sans, "WAF.Example.COM"));
        assert!(san_covers_host(&sans, "pingwaf"));
        assert!(san_covers_host(&sans, "::1"));
        assert!(san_covers_host(&sans, "127.0.0.1"));
        assert!(!san_covers_host(&sans, "edge.example.com"));
        assert!(!san_covers_host(&sans, "10.0.0.1"));
    }

    #[test]
    fn the_verification_name_prefers_the_common_name_then_a_dns_san() {
        let sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "pingwaf".to_string(),
        ];
        assert_eq!(
            pick_tls_name(&sans, Some("pingwaf")).as_deref(),
            Some("pingwaf")
        );
        // The common name only counts when it is also a SAN.
        assert_eq!(
            pick_tls_name(&sans, Some("elsewhere.example.com")).as_deref(),
            Some("pingwaf")
        );
        // localhost is skipped while another DNS name exists.
        assert_eq!(
            pick_tls_name(&sans[..1], Some("localhost")).as_deref(),
            Some("localhost")
        );
        // An IP-only certificate has no name to verify against.
        assert_eq!(
            pick_tls_name(&["127.0.0.1".to_string(), "::1".to_string()], None),
            None
        );
    }

    fn cert_model(
        source: &str,
        sans: &[&str],
        common_name: Option<&str>,
    ) -> control_plane_certificate::Model {
        control_plane_certificate::Model {
            id: Uuid::new_v4(),
            source: source.to_string(),
            cert_pem:
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
                    .to_string(),
            key_pem: String::new(),
            subject_dn: "CN=PingWAF Control Plane".to_string(),
            common_name: common_name.map(str::to_string),
            sans: serde_json::json!(sans),
            serial: "01".to_string(),
            fingerprint_sha256: "ab".repeat(32),
            not_before: Utc::now(),
            not_after: Utc::now(),
            is_active: true,
            created_by: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn a_self_signed_certificate_is_pinned_and_verified_by_a_san() {
        // Dialling the dashboard name: the certificate does not name it, so the
        // command pins the CA and verifies against the SAN the pair carries.
        let cert = cert_model(
            tls_source::SELF_SIGNED,
            &["localhost", "127.0.0.1", "::1", "pingwaf"],
            Some("PingWAF Control Plane"),
        );
        let tls = enrollment_tls("waf.pursearea.cn", Some(&cert));
        assert_eq!(tls.certificate_source, "self_signed");
        assert!(
            tls.server_ca_pem.is_some(),
            "a self-signed pair must be pinned"
        );
        assert_eq!(tls.server_tls_name.as_deref(), Some("pingwaf"));
        assert_eq!(tls.certificate_warning, None);

        // Dialling a name the certificate carries needs no tls-name override.
        let tls = enrollment_tls("pingwaf", Some(&cert));
        assert_eq!(tls.server_tls_name, None);
        assert!(tls.server_ca_pem.is_some());
    }

    #[test]
    fn an_uploaded_certificate_needs_no_pinning() {
        let cert = cert_model(
            tls_source::UPLOADED,
            &["waf.example.com"],
            Some("waf.example.com"),
        );
        let tls = enrollment_tls("waf.example.com", Some(&cert));
        assert_eq!(tls.certificate_source, "uploaded");
        assert_eq!(
            tls.server_ca_pem, None,
            "a public chain must not be pinned"
        );
        assert_eq!(tls.server_tls_name, None);
        assert_eq!(tls.certificate_warning, None);
    }

    #[test]
    fn a_certificate_without_a_usable_name_reports_a_warning() {
        // IP-only certificate dialled by hostname: nothing to verify against.
        let cert = cert_model(tls_source::SELF_SIGNED, &["127.0.0.1"], None);
        let tls = enrollment_tls("waf.example.com", Some(&cert));
        assert!(tls.server_tls_name.is_none());
        assert!(tls.server_ca_pem.is_some());
        assert!(tls.certificate_warning.is_some());

        // No certificate row at all.
        let tls = enrollment_tls("waf.example.com", None);
        assert_eq!(tls.certificate_source, "unknown");
        assert!(tls.certificate_warning.is_some());
    }

    #[test]
    fn enrollment_detects_certificate_rotation_before_minting_a_key() {
        let cert = cert_model(tls_source::SELF_SIGNED, &["localhost"], None);
        assert!(check_grpc_certificate(None, Some(&cert)).is_ok());
        assert!(check_grpc_certificate(Some(&cert.id), Some(&cert)).is_ok());
        assert!(check_grpc_certificate(Some(&cert.id), None).is_err());
        assert!(
            check_grpc_certificate(Some(&Uuid::new_v4()), Some(&cert)).is_err()
        );
    }

    #[test]
    fn enrollment_uses_grpc_listener_without_changing_explicit_defaults() {
        let mut config = crate::config::ServerConfig::default();
        config.grpc_addr = "127.0.0.1:9091".into();
        let origin = endpoint("https://[2001:db8::1]:9080");
        let auto = enrollment_endpoint(&config, &origin, None).unwrap();
        assert_eq!(auto.url, "https://[2001:db8::1]:9091");
        let explicit = enrollment_endpoint(
            &config,
            &origin,
            Some("https://proxy.example"),
        )
        .unwrap();
        assert_eq!(explicit.url, "https://proxy.example:9090");
        let cert = cert_model(tls_source::SELF_SIGNED, &["localhost"], None);
        let tls = grpc_enrollment_tls(&config, &auto, Some(&cert));
        assert!(tls.certificate_warning.unwrap().contains("loopback"));
        assert!(tls.server_ca_pem.is_some());
        config.grpc_tls_cert = Some("separate.pem".into());
        assert!(grpc_enrollment_tls(&config, &auto, Some(&cert))
            .server_ca_pem
            .is_none());
        config.grpc_tls_mode = crate::config::GrpcTlsMode::Off;
        let plain = enrollment_endpoint(&config, &origin, None).unwrap();
        assert_eq!(plain.url, "http://[2001:db8::1]:9091");
        let tls = grpc_enrollment_tls(&config, &plain, Some(&cert));
        assert!(tls.server_ca_pem.is_none() && tls.server_tls_name.is_none());
    }

    #[test]
    fn wildcard_matches_one_label_but_never_becomes_a_tls_argument() {
        let sans = vec!["*.example.org".to_string(), "bad name".to_string()];
        assert!(san_covers_host(&sans, "a.example.org"));
        assert!(!san_covers_host(&sans, "a.b.example.org"));
        assert_eq!(pick_tls_name(&sans, None), None);
    }
}
