//! Entities describing a protected site: the site row itself, its origin
//! servers and its TLS material.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Lifecycle of a site.
pub mod site_status {
    pub const ACTIVE: &str = "active";
    pub const PAUSED: &str = "paused";
    pub const PENDING: &str = "pending";

    pub fn is_valid(status: &str) -> bool {
        matches!(status, ACTIVE | PAUSED | PENDING)
    }
}

/// Validation for `sites.trusted_header`.
///
/// The data plane reads the client IP from whatever name the site stores
/// (`pingap_core::http_header::ProxyTrust::header` is a free-form
/// string), so the console offers four presets plus a custom entry. Any name
/// the HTTP grammar allows is accepted, except the ones that cannot safely
/// carry a client address:
///
/// - hop-by-hop / framing headers (`connection`, `transfer-encoding`, `host`,
///   …): proxies consume or rewrite them, so whatever arrives is not an
///   address the peer put there;
/// - credential headers (`authorization`, `cookie`, `set-cookie`): resolving
///   an IP from them would copy a secret into the access log;
/// - the standardized `Forwarded` header: this proxy does not parse its
///   `for=` syntax, so trusting it would silently resolve nothing. Use
///   `x-forwarded-for` (which carries the same information in the de-facto
///   format) instead.
pub mod trusted_header {
    pub const X_FORWARDED_FOR: &str = "x-forwarded-for";
    pub const X_REAL_IP: &str = "x-real-ip";
    pub const CF_CONNECTING_IP: &str = "cf-connecting-ip";
    pub const TRUE_CLIENT_IP: &str = "true-client-ip";

    /// Presets the console offers; every other valid name is a custom entry.
    pub const PRESETS: [&str; 4] =
        [X_FORWARDED_FOR, X_REAL_IP, CF_CONNECTING_IP, TRUE_CLIENT_IP];

    pub const DEFAULT: &str = X_FORWARDED_FOR;

    /// Longest accepted header name, in bytes.
    pub const MAX_LEN: usize = 64;

    /// The standardized `Forwarded` header, rejected for the reason above.
    const FORWARDED: &str = "forwarded";

    /// Names that never carry the client IP (see the module docs).
    pub const DENIED: [&str; 14] = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
        "expect",
        "authorization",
        "cookie",
        "set-cookie",
    ];

    /// Trims, lower-cases and validates a configured header name.
    ///
    /// An empty (or whitespace-only) value resets to [`DEFAULT`], which is
    /// how the console clears a custom entry. Errors are the operator-facing
    /// `400` message, so they name the offending value and the reason.
    pub fn normalize(value: &str) -> Result<String, String> {
        let header = value.trim().to_ascii_lowercase();
        if header.is_empty() {
            return Ok(DEFAULT.to_string());
        }
        validate(&header)?;
        Ok(header)
    }

    /// Validates an already trimmed and lower-cased header name.
    pub fn validate(header: &str) -> Result<(), String> {
        if header.is_empty() {
            return Err("trusted header must not be empty".to_string());
        }
        if header.len() > MAX_LEN {
            return Err(format!(
                "trusted header must be at most {MAX_LEN} characters"
            ));
        }
        // Lower-casing only touches ASCII, so a non-ASCII name keeps its
        // multi-byte characters here and is rejected below.
        if !header.bytes().all(is_token_char) {
            return Err(format!(
                "trusted header '{header}' is not a valid HTTP header name"
            ));
        }
        if header == FORWARDED {
            return Err(
                "trusted header 'forwarded' is not supported: this proxy does not parse the standardized Forwarded syntax, use x-forwarded-for instead"
                    .to_string(),
            );
        }
        if DENIED.contains(&header) {
            return Err(format!(
                "trusted header '{header}' cannot carry the client IP: it is a hop-by-hop, framing or credential header"
            ));
        }
        Ok(())
    }

    /// Whether `header` is one of the presets (the console renders a custom
    /// input for everything else).
    pub fn is_preset(header: &str) -> bool {
        PRESETS.contains(&header)
    }

    /// RFC 7230 `tchar`: the characters an HTTP header name may contain.
    fn is_token_char(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
    }
}

/// `sites` — one protected site, served on one or more hostnames.
pub mod sites {
    use super::*;

    pub fn parse_listener(value: &str) -> Option<(u16, &str)> {
        let (protocol, number) = value.split_once(':')?;
        let port = number.parse::<u16>().ok()?;
        (matches!(protocol, "http" | "https") && port > 0 && number == port.to_string())
            .then_some((port, protocol))
    }

    #[derive(
        Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
    )]
    #[sea_orm(table_name = "sites")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub user_id: Uuid,
        pub name: String,
        /// The primary hostname; it is the one certificate issuance and
        /// display default to.
        pub domain: String,
        /// Extra hostnames served by the same site, each with the same
        /// routing, WAF and cache configuration as `domain`.
        pub alternate_domains: Vec<String>,
        /// Internal until managed delivery is ready. Some REST handlers
        /// serialize this entity directly; do not expose the gated fields.
        #[serde(skip)]
        pub ingress_port: Option<i32>,
        #[serde(skip)]
        pub ingress_protocol: Option<String>,
        #[serde(default)]
        pub additional_ingresses: Vec<String>,
        /// NULL for a reverse proxy, including all sites created before migration 110.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub site_handler: Option<Json>,
        /// Clusters (agent tags) this site is delivered to. Empty keeps the
        /// legacy behaviour (the agent's own site scope decides); non-empty
        /// makes the tag match authoritative, so the site's rules, TLS posture
        /// and certificate follow every agent carrying one of these tags.
        pub target_tags: Vec<String>,
        pub status: String,
        pub plan: String,
        /// Disk budget, in MiB, the agents may use for this site's cache.
        pub cache_quota_mb: i32,
        /// Site-level single-file cache cap, in MiB; `None` follows the
        /// global `cache_settings.max_file_size_mb`. Validated against the
        /// global ceiling at write time and clamped in the data plane.
        pub cache_max_file_size_mb: Option<i32>,
        /// NULL follows configured rules and categories for legacy API clients.
        pub cache_enabled: Option<bool>,
        /// Per-content-type single-file caps, in MiB, keyed by
        /// `html/css/js/image/font/media/other`; a missing key follows
        /// `cache_max_file_size_mb` (then the global ceiling). `None` when
        /// the site does not override any type.
        pub cache_type_limits_mb: Option<Json>,
        /// Extension-based cache type policy (five content families with
        /// toggle, TTLs and extension lists). `None` when unconfigured.
        pub cache_type_policy: Option<Json>,
        /// Per-site image optimization policy (`image_optim` plugin): the
        /// switch, output formats and encoder qualities. `None` = never
        /// configured; an object with `enabled = false` is a deliberate off.
        pub image_optimization: Option<Json>,
        pub response_compression_enabled: bool,
        /// The site sits behind a CDN / reverse proxy: security features key
        /// on the forwarded-header client IP, not the direct TCP peer.
        pub trust_proxy_headers: bool,
        /// Lower-case forwarded header the client IP is read from: one of
        /// [`trusted_header::PRESETS`] or any other HTTP header name the
        /// operator's CDN uses (e.g. `cdn-src-ip`). Validated by
        /// [`trusted_header::normalize`].
        pub trusted_header: String,
        /// Take the last `x-forwarded-for` entry (nearest proxy) instead of
        /// the first one, which the client can spoof. Ignored for every other
        /// header: a custom header is read as a single address, and a
        /// duplicate header falls back to the TCP peer.
        pub trust_last_hop: bool,
        /// Behaviour while the control plane is unreachable and the host has
        /// no synced rule bundle: `inherit` (follow the global default),
        /// `open` (keep proxying) or `closed` (answer 503).
        pub failover_policy: String,
        /// CIDR ranges of proxies allowed to influence the resolved client
        /// IP. Only connections from these peers read the forwarded header;
        /// an empty list trusts nothing.
        pub trusted_proxy_ranges: Vec<String>,
        /// How client-identity headers are forwarded to the origin:
        /// `append` (trusted chain + peer), `replace` (resolved client IP
        /// only) or `off` (remove them). Empty on rows written before the
        /// column existed; the API treats it as `append`.
        pub forwarded_headers: String,
        /// IP groups whose ranges are merged into `trusted_proxy_ranges`
        /// when the agent configuration is built. Lets operators track
        /// vendor-published proxy networks (e.g. the built-in Cloudflare
        /// subscription) instead of pasting CIDRs by hand.
        pub trusted_proxy_group_ids: Vec<Uuid>,
        /// Site-wide default for verifying an HTTPS origin's certificate:
        /// `Some` pins every pool of this site that does not pin its own
        /// `verify_cert`; `None` means the site has no opinion and each pool
        /// follows the deployment-wide `origin_settings.verify_cert`.
        pub origin_verify_cert: Option<bool>,
        /// Per-site downstream read/write timeout, in seconds. Applied after
        /// the site's Location matches; request headers still use the
        /// listener default.
        pub downstream_timeout_secs: i32,
        /// Response body replacement policy, compiled into the site's
        /// `sub_filter` plugin instance in the agent configuration. `None`
        /// leaves every response untouched.
        #[sea_orm(column_type = "JsonBinary")]
        pub response_replace: Option<Json>,
        pub created_at: DateTimeUtc,
        pub updated_at: DateTimeUtc,
    }

    impl Model {
        /// Issuance is a property of every public listener on this site.
        pub fn allows_certificate_issuance(&self) -> bool {
            matches!((self.ingress_port, self.ingress_protocol.as_deref()),
                (None, None) | (Some(80), Some("http")) | (Some(443), Some("https")))
                && self.additional_ingresses.iter().all(|entry|
                    matches!(entry.as_str(), "http:80" | "https:443"))
        }
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `site_upstreams` — origin servers the agents load balance across.
pub mod site_upstreams {
    use super::*;

    #[derive(
        Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
    )]
    #[sea_orm(table_name = "site_upstreams")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub site_id: Uuid,
        pub pool_id: Uuid,
        /// Kept for the upcoming node-group feature; not part of the API
        /// surface (the node name never took part in forwarding, load
        /// balancing or health checks).
        #[serde(skip_serializing)]
        pub name: String,
        pub address: String,
        pub weight: i32,
        pub tls: bool,
        pub health_status: String,
        pub created_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `site_upstream_pools` — a group of origin nodes sharing one
/// load-balancing algorithm and origin TLS setting.
pub mod site_upstream_pools {
    use super::*;

    #[derive(
        Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
    )]
    #[sea_orm(table_name = "site_upstream_pools")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub site_id: Uuid,
        pub name: String,
        /// pingap LB spec: `round_robin` or `hash:<type>[:<key>]`.
        pub lb_algorithm: String,
        /// Non-empty enables TLS to the origin and sets the SNI.
        pub sni: Option<String>,
        /// Origin certificate check for this pool: `Some` pins it, `None`
        /// means the pool follows the deployment-wide
        /// `origin_settings.verify_cert`.
        pub verify_cert: Option<bool>,
        /// Active HTTP health check for this pool's nodes; `false` leaves the
        /// agent's data plane on its default bare TCP probe.
        pub health_check_enabled: bool,
        /// Probe path; always starts with `/`.
        pub health_check_path: String,
        /// Seconds between probe rounds. The data plane's scheduler aligns
        /// this to 10s grid steps, so values are effectively rounded up.
        pub health_check_interval_seconds: i32,
        /// Probe connect/read timeout in milliseconds.
        pub health_check_timeout_ms: i32,
        /// Consecutive failed probes before a node is marked unhealthy.
        pub health_check_unhealthy_threshold: i32,
        /// Consecutive successful probes before a node is marked healthy.
        pub health_check_healthy_threshold: i32,
        /// Address family the agent may resolve this pool's origin names to:
        /// `auto` (default) prefers IPv4 and keeps IPv6 only for a host
        /// without an A record, `ipv4`/`ipv6` pin one family. An IP literal
        /// origin ignores it. The DB CHECK constraint accepts exactly these
        /// three values.
        pub address_family: String,
        /// Tunnel connector that reaches this pool's origins. `None` keeps
        /// them direct: the edge dials the address itself.
        pub tunnel_id: Option<Uuid>,
        /// Upstream post-quantum policy: `inherit` (default, follows the
        /// deployment setting), `prefer`, `require` or `off`.
        pub pq_mode: String,
        /// Latest origin TLS probe: negotiated key-exchange group.
        pub last_kx_group: Option<String>,
        /// Latest origin TLS probe: whether the origin negotiated a hybrid
        /// PQ group.
        pub last_pq: Option<bool>,
        /// When the latest origin TLS probe ran.
        pub last_probed_at: Option<DateTimeUtc>,
        pub is_default: bool,
        pub created_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// Route match types accepted in `site_routes.match_type`.
pub mod route_match_type {
    pub const PREFIX: &str = "prefix";
    pub const EXACT: &str = "exact";
    pub const REGEX: &str = "regex";

    pub fn is_valid(value: &str) -> bool {
        matches!(value, PREFIX | EXACT | REGEX)
    }
}

/// `site_routes` — maps request paths to an origin pool.
pub mod site_routes {
    use super::*;

    #[derive(
        Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
    )]
    #[sea_orm(table_name = "site_routes")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub site_id: Uuid,
        pub name: String,
        pub match_type: String,
        pub path: String,
        /// Manual location weight; `None` uses pingap's auto weight.
        pub priority: Option<i32>,
        pub enabled: bool,
        pub pool_id: Uuid,
        /// IP group whose ranges gate this route; `None` matches every client.
        pub ip_group_id: Option<Uuid>,
        /// Strip the matched prefix from the path forwarded upstream. Only a
        /// prefix route can strip; the API rejects it for exact/regex.
        pub strip_prefix: bool,
        /// Fixed path replacing the whole upstream path; wins over
        /// `strip_prefix`. `None` forwards the (possibly stripped) path.
        pub rewrite_path: Option<String>,
        /// `Host` header sent to the origin for this route. `None` keeps the
        /// client's Host (the historic behaviour); a value pins the virtual
        /// host the origin answers for, mirroring
        /// `pingap_config::LocationConf::upstream_host`.
        pub upstream_host: Option<String>,
        pub created_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `site_ssl` — uploaded certificate material or ACME settings.
///
/// `key_pem` is a private key; it is serialised nowhere (the API strips it) and
/// only leaves the control plane inside the gRPC config pushed to agents.
pub mod site_ssl {
    use super::*;

    #[derive(
        Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
    )]
    #[sea_orm(table_name = "site_ssl")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        #[sea_orm(unique)]
        pub site_id: Uuid,
        pub cert_pem: Option<String>,
        #[sea_orm(column_type = "Text")]
        pub key_pem: Option<String>,
        pub issuer: Option<String>,
        pub domain: String,
        pub expires_at: Option<DateTimeUtc>,
        pub auto_renew: bool,
        pub acme_email: Option<String>,
        pub acme_challenge_type: Option<String>,
        pub acme_dns_provider: Option<String>,
        #[sea_orm(column_type = "JsonBinary")]
        pub acme_dns_config: Option<Json>,
        /// Whether the domain is served over HTTPS at all.
        pub https_enabled: bool,
        pub min_tls_version: String,
        /// `None` means "up to whatever the agent's TLS stack supports".
        pub max_tls_version: Option<String>,
        /// Fall back to a generated certificate when none is configured.
        pub self_signed: bool,
        /// Certificate picked from `site_certificates` for this site.
        pub certificate_id: Option<Uuid>,
        pub mtls_enabled: bool,
        #[sea_orm(column_type = "Text")]
        pub mtls_client_ca: Option<String>,
        /// Organization a presented client certificate must carry; `None`
        /// accepts any organization.
        pub mtls_organization: Option<String>,
        /// Whether a request without a client certificate is rejected.
        pub mtls_require_client_cert: bool,
        pub hsts_enabled: bool,
        pub hsts_max_age: i32,
        pub always_use_https: bool,
        /// Whether the site answers HTTP/1.1 requests.
        pub http1_enabled: bool,
        /// Whether the site answers HTTP/2 requests. Both switches cannot be
        /// off at once; the API rejects that combination.
        pub http2_enabled: bool,
        /// Downstream post-quantum key-exchange policy: `prefer` (default),
        /// `require` or `off`.
        pub pq_mode: String,
        /// Negotiated TLS version from the latest agent heartbeat sample.
        pub last_tls_version: Option<String>,
        /// Negotiated key-exchange group from the latest sample.
        pub last_kx_group: Option<String>,
        /// Whether the latest sample negotiated a hybrid PQ group.
        pub last_pq: Option<bool>,
        /// When the latest sample arrived.
        pub last_posture_at: Option<DateTimeUtc>,
        /// TLS backend of the agent that reported the sample.
        pub last_tls_backend: Option<String>,
        /// Whether that agent can negotiate the hybrid PQ group.
        pub last_pq_available: Option<bool>,
        pub created_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// ACME challenge types accepted in `site_ssl.acme_challenge_type`.
pub mod acme_challenge {
    pub const HTTP_01: &str = "http-01";
    pub const DNS_01: &str = "dns-01";

    pub fn is_valid(challenge: &str) -> bool {
        matches!(challenge, HTTP_01 | DNS_01)
    }
}

/// Post-quantum key-exchange policies accepted in `site_ssl.pq_mode`.
pub mod pq_mode {
    pub const PREFER: &str = "prefer";
    pub const REQUIRE: &str = "require";
    pub const OFF: &str = "off";

    pub const ALL: [&str; 3] = [PREFER, REQUIRE, OFF];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value)
    }
}

/// Post-quantum policies accepted in `site_upstream_pools.pq_mode`.
pub mod upstream_pq_mode {
    /// Follow the deployment-wide setting.
    pub const INHERIT: &str = "inherit";
    pub const PREFER: &str = "prefer";
    pub const REQUIRE: &str = "require";
    pub const OFF: &str = "off";

    pub const ALL: [&str; 4] = [INHERIT, PREFER, REQUIRE, OFF];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value)
    }
}

/// TLS protocol versions accepted in `site_ssl.min_tls_version` and
/// `site_ssl.max_tls_version`.
pub mod tls_version {
    pub const TLS_10: &str = "1.0";
    pub const TLS_11: &str = "1.1";
    pub const TLS_12: &str = "1.2";
    pub const TLS_13: &str = "1.3";

    pub const ALL: [&str; 4] = [TLS_10, TLS_11, TLS_12, TLS_13];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value)
    }

    /// Position in `ALL`, used to check that a lower bound is not above the
    /// upper bound.
    pub fn rank(value: &str) -> Option<usize> {
        ALL.iter().position(|item| *item == value)
    }

    /// Canonicalises `TLSv1.2`, `tls1.2` and `1.2` to `1.2`.
    pub fn normalise(value: &str) -> Option<String> {
        let lower = value.trim().to_ascii_lowercase();
        let stripped = lower
            .strip_prefix("tlsv")
            .or_else(|| lower.strip_prefix("tls"))
            .unwrap_or(&lower);
        is_valid(stripped).then(|| stripped.to_string())
    }
}

/// One literal or regex replacement of a site's [`ResponseReplaceConfig`].
///
/// The pair maps onto one entry of pingap's `sub_filter` plugin
/// (`pingap-plugin/src/sub_filter.rs`): `sub_filter '<pattern>'
/// '<replacement>' g` for a literal rule, `subs_filter '...' '...' g` when
/// [`Self::is_regex`] is set.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ResponseReplaceRule {
    /// Text (or regex, when `is_regex`) the response body is searched for.
    pub pattern: String,
    /// Text substituted for every match. Must not be empty: the data plane's
    /// rule parser only matches a quoted, non-empty replacement, so an empty
    /// one would make the whole plugin fail to build.
    ///
    /// With `is_regex` the data plane hands this to `regex`'s `replace_all`,
    /// which runs it through `Captures::expand` — `$1` / `$name` are capture
    /// references, not literal dollars. A literal replacement (the default)
    /// is never expanded.
    pub replacement: String,
    /// Compile `pattern` as a regular expression instead of a literal.
    #[serde(default)]
    pub is_regex: bool,
}

/// A site's response body replacement policy: the JSONB document stored in
/// `sites.response_replace`, and the source of the site's `sub_filter` plugin
/// instance in the generated agent configuration.
///
/// ```json
/// {
///   "path": "^/.*",
///   "status_codes": [200],
///   "rules": [
///     { "pattern": "Google", "replacement": "PingWAF", "is_regex": false }
///   ]
/// }
/// ```
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ResponseReplaceConfig {
    /// Regex the request path must match; empty applies to every path.
    #[serde(default)]
    pub path: String,
    /// Status codes the replacement applies to; empty applies to all of them.
    #[serde(default)]
    pub status_codes: Vec<u16>,
    /// Replacements applied in order; empty is a no-op policy.
    #[serde(default)]
    pub rules: Vec<ResponseReplaceRule>,
}

impl ResponseReplaceConfig {
    /// Reads a stored `sites.response_replace` document.
    ///
    /// `None` when the column is empty or the document does not match this
    /// shape: the data plane then leaves responses untouched instead of
    /// failing to build its whole configuration over one bad row.
    pub fn from_json(value: &Json) -> Option<Self> {
        serde_json::from_value(value.clone()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::trusted_header;

    #[test]
    fn presets_pass_through_unchanged() {
        for preset in trusted_header::PRESETS {
            assert_eq!(preset, trusted_header::normalize(preset).unwrap());
            assert!(trusted_header::is_preset(preset));
        }
        assert!(!trusted_header::is_preset("cdn-src-ip"));
    }

    #[test]
    fn a_custom_cdn_header_is_accepted() {
        // Issue #138: a CDN that names its own header (Bunny/Fastly style)
        // must be usable instead of only the four presets.
        assert_eq!(
            "cdn-src-ip",
            trusted_header::normalize("cdn-src-ip").unwrap()
        );
        assert_eq!(
            "x-cdn-client-ip",
            trusted_header::normalize("X-CDN-Client-IP").unwrap()
        );
    }

    #[test]
    fn surrounding_whitespace_is_trimmed_and_the_name_lowercased() {
        assert_eq!(
            "cdn-src-ip",
            trusted_header::normalize("  CDN-Src-IP  ").unwrap()
        );
        assert_eq!(
            "x-real-ip",
            trusted_header::normalize("\tX-Real-IP\r\n").unwrap()
        );
    }

    #[test]
    fn an_empty_value_resets_to_the_default() {
        assert_eq!(
            trusted_header::DEFAULT,
            trusted_header::normalize("").unwrap()
        );
        assert_eq!(
            trusted_header::DEFAULT,
            trusted_header::normalize("   \t ").unwrap()
        );
    }

    #[test]
    fn an_overlong_name_is_rejected() {
        let longest = "x".repeat(trusted_header::MAX_LEN);
        assert_eq!(longest, trusted_header::normalize(&longest).unwrap());

        let too_long = "x".repeat(trusted_header::MAX_LEN + 1);
        let error = trusted_header::normalize(&too_long).unwrap_err();
        assert!(error.contains("at most 64 characters"), "{error}");
    }

    #[test]
    fn names_outside_the_http_token_grammar_are_rejected() {
        for value in [
            "x real ip",
            "x-real-ip:",
            "x-real-ip,",
            "x-real-ip\r\nx-injected: 1",
            "café",
            "x\"real\"",
            "(x-real-ip)",
        ] {
            let error = trusted_header::normalize(value).unwrap_err();
            assert!(
                error.contains("not a valid HTTP header name"),
                "{value}: {error}"
            );
        }
    }

    #[test]
    fn hop_by_hop_framing_and_credential_names_are_rejected() {
        for denied in trusted_header::DENIED {
            let error = trusted_header::normalize(denied).unwrap_err();
            assert!(error.contains(denied), "{denied}: {error}");
            assert!(error.contains("cannot carry the client IP"), "{error}");
        }
    }

    #[test]
    fn the_standardized_forwarded_header_is_rejected() {
        // The console used to advertise `forwarded`; the data plane never
        // parsed its `for=` syntax, so a site configured with it silently
        // resolved nothing.
        let error = trusted_header::normalize("Forwarded").unwrap_err();
        assert!(error.contains("not supported"), "{error}");
        assert!(error.contains("x-forwarded-for"), "{error}");
        // Its de-facto sibling stays the supported spelling.
        assert!(trusted_header::normalize("x-forwarded-for").is_ok());
    }

    #[test]
    fn every_rfc_7230_token_character_is_accepted() {
        // `!#$%&'*+-.^_`|~` are all legal in a header name; the validator
        // must not be narrower than the grammar the data plane accepts.
        assert_eq!(
            "x!#$%&'*+-.^_`|~ip",
            trusted_header::normalize("x!#$%&'*+-.^_`|~ip").unwrap()
        );
    }

    #[test]
    fn an_empty_name_fails_validation_but_resets_through_normalize() {
        assert!(trusted_header::validate("").is_err());
        assert_eq!(
            trusted_header::DEFAULT,
            trusted_header::normalize("").unwrap()
        );
    }
}
