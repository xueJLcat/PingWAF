//! Aggregation endpoints backing the dashboard charts: traffic over time, the
//! rules that fire most often, the loudest client IPs, the busiest networks
//! (ASNs) and the hottest paths.
//!
//! The queries are hand-written SQL because sea-query's builder cannot express
//! `FILTER (WHERE …)` aggregates or `date_trunc` bucketing without giving up
//! most of the readability.

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Json;
use axum::Router;
use chrono::{DateTime, Duration, Utc};
use sea_orm::{
    ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect, TryGetable,
    Value,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::common::{
    deserialize_i64, load_site_read, non_empty, parse_optional_datetime,
    parse_uuid, query_all,
};
use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::models::site;

/// Default look-back window for every analytics endpoint.
const DEFAULT_WINDOW_HOURS: i64 = 24;
/// Analytics scans more rows than the log endpoints, so the ceiling is tighter.
const MAX_WINDOW_DAYS: i64 = 31;
/// Upper bound for the `limit` query parameter.
const MAX_LIMIT: i64 = 100;
/// Buckets returned by `requests-over-time` are capped so that a year-long
/// minute-granularity request cannot blow up the response.
const MAX_BUCKETS: i64 = 8 * 1024;

/// `date_trunc` fields the API accepts.
const INTERVALS: [&str; 4] = ["minute", "hour", "day", "week"];

/// Sites tracked by the per-site traffic chart.
const TOP_SITES_LIMIT: i64 = 8;
/// Upper bound on the site rows `GET /analytics/sites` loads for the
/// admin global view. The control plane realistically serves far fewer
/// sites; the cap turns an unbounded `site::find().all()` into a bounded
/// query (newest sites first) and the response's `truncated` flag says
/// the list was cut.
const SITES_OVERVIEW_CAP: usize = 500;

/// Fixed bucket widths (seconds) accepted by `/analytics/traffic`.
const TRAFFIC_STEPS: [i64; 8] = [5, 10, 30, 60, 300, 900, 3600, 86_400];

#[derive(Debug, Deserialize)]
pub struct RangeQuery {
    pub site_id: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    /// Named window (`24h` | `7d` | `30d`), equivalent to an explicit
    /// from/to pair (C5/L4-001). Explicit `from`/`to` win when both are sent;
    /// only `/analytics/ai-crawlers` consumes it today.
    #[serde(default)]
    pub range: Option<String>,
    /// `minute`, `hour` (default), `day` or `week`.
    #[serde(default = "default_interval")]
    pub interval: String,
    /// `deserialize_i64` keeps the value usable when the struct is flattened
    /// into another query struct (`TopIpsQuery`), where serde buffers every
    /// value as a string before parsing.
    #[serde(default = "default_limit", deserialize_with = "deserialize_i64")]
    pub limit: i64,
}

/// Query string of `GET /api/v1/analytics/top-ips`.
///
/// `blocked_only` is kept out of [`RangeQuery`] on purpose: the rest of the
/// analytics endpoints share that struct, and an ignored-but-accepted parameter
/// would be a wider contract than the endpoint actually honours.
#[derive(Debug, Deserialize)]
pub struct TopIpsQuery {
    #[serde(flatten)]
    pub range: RangeQuery,
    /// `true` ranks IPs by security events with action=block. Absent or
    /// `false` keeps the access-log ranking used by the site traffic page.
    #[serde(default)]
    pub blocked_only: Option<String>,
}

/// Parses `blocked_only`; anything outside the documented set is a 400 rather
/// than a silent fallback, so a typo cannot quietly narrow or widen the table.
fn parse_blocked_only(raw: Option<String>) -> Result<bool, Box<Response>> {
    fn invalid() -> Box<Response> {
        Box::new(crate::api::contract_error(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_blocked_only",
            "blocked_only must be one of true, false, 1, 0, yes, no",
        ))
    }

    match raw {
        None => Ok(false),
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(invalid()),
        },
    }
}

/// Maps a named `range` value onto its window length in hours
/// (`24h` → 24, `7d` → 168, `30d` → 720); `None` for anything else.
fn range_window_hours(raw: &str) -> Option<i64> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "24h" => Some(24),
        "7d" => Some(7 * 24),
        "30d" => Some(30 * 24),
        _ => None,
    }
}

/// Converts a named `range` into its explicit `from`/`to` equivalent (C5),
/// shared by every endpoint that accepts the parameter. Explicit `from`/`to`
/// win when both are given; an unknown range is a 400 `invalid_range`.
fn expand_range(query: RangeQuery) -> Result<RangeQuery, Box<Response>> {
    match non_empty(&query.range) {
        None => Ok(query),
        Some(raw) => match range_window_hours(&raw) {
            Some(hours) if query.from.is_none() && query.to.is_none() => {
                let to = Utc::now();
                Ok(RangeQuery {
                    from: Some((to - Duration::hours(hours)).to_rfc3339()),
                    to: Some(to.to_rfc3339()),
                    range: None,
                    ..query
                })
            },
            Some(_) => Ok(query),
            None => Err(Box::new(crate::api::contract_error(
                axum::http::StatusCode::BAD_REQUEST,
                "invalid_range",
                "range must be one of 24h, 7d, 30d",
            ))),
        },
    }
}

fn default_interval() -> String {
    "hour".to_string()
}

fn default_limit() -> i64 {
    10
}

#[derive(Debug, Deserialize)]
pub struct TrafficQuery {
    pub site_id: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    /// Bucket width in seconds; one of [`TRAFFIC_STEPS`] (default 5).
    #[serde(default = "default_traffic_step")]
    pub step: i64,
}

fn default_traffic_step() -> i64 {
    5
}

/// Resolved query parameters shared by every endpoint below.
struct Resolved {
    /// `None` means "every site the caller may see" (administrators only).
    site_id: Option<Uuid>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    interval: String,
    limit: i64,
}

impl Resolved {
    /// Builds the `WHERE` fragment plus its bound values.
    fn filter(&self, table: &str) -> (String, Vec<Value>) {
        let mut sql =
            format!("{table}.timestamp >= $1 AND {table}.timestamp < $2");
        let mut values: Vec<Value> = vec![self.from.into(), self.to.into()];
        if let Some(id) = self.site_id {
            sql.push_str(" AND site_id = $3");
            values.push(id.into());
        }
        (sql, values)
    }

    /// Index of the next free `$n` placeholder.
    fn next_placeholder(&self) -> usize {
        if self.site_id.is_some() {
            4
        } else {
            3
        }
    }

    /// The row cap, re-clamped and widened to `u64` here rather than at the
    /// call site so no caller can hand the query builder an unclamped or
    /// differently-typed value. `resolve` already clamps; this is the single
    /// place a `LIMIT` value can come from.
    fn bound_limit(&self) -> u64 {
        u64::try_from(self.limit.clamp(1, MAX_LIMIT)).unwrap_or(1)
    }
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub site_id: Option<Uuid>,
    pub requests: i64,
    pub unique_ips: i64,
    pub cache_hits: i64,
    pub cache_hit_rate: f64,
    /// Outbound bytes served straight from the edge cache
    /// (`SUM(response_size) FILTER (WHERE cache_status = 'hit')`) — the
    /// traffic the origin did not have to produce within the window.
    pub cache_saved_bytes: i64,
    pub avg_latency_ms: i64,
    pub max_latency_ms: i64,
    pub client_errors: i64,
    pub server_errors: i64,
    pub security_events: i64,
    pub blocked_requests: i64,
    pub distinct_attackers: i64,
    pub rules_triggered: i64,
}

#[derive(Debug, Serialize)]
pub struct TimeBucket {
    pub bucket: DateTime<Utc>,
    pub requests: i64,
    pub cache_hits: i64,
    pub cache_saved_bytes: i64,
    pub client_errors: i64,
    pub server_errors: i64,
    pub avg_latency_ms: i64,
    /// Median total latency in the bucket. A mean hides the tail that users
    /// actually feel, so the chart plots p50/p90/p99 together.
    pub p50_latency_ms: i64,
    pub p90_latency_ms: i64,
    pub p99_latency_ms: i64,
    pub blocked: i64,
}

#[derive(Debug, Serialize)]
pub struct TopRule {
    pub rule_id: String,
    pub rule_name: String,
    pub action: String,
    pub hits: i64,
    pub unique_ips: i64,
}

#[derive(Debug, Serialize)]
pub struct TopIp {
    pub client_ip: String,
    pub country_code: Option<String>,
    pub requests: i64,
    pub blocked: i64,
    /// Site the IP most recently requested (the natural target for a
    /// one-click block/challenge from the dashboard's cross-site view);
    /// `None` when the log rows carry no resolvable site.
    pub top_site_id: Option<Uuid>,
    /// Autonomous system the address belongs to, when the edge resolved one.
    /// `None` for private addresses, an agent without GeoIP ASN data, and rows
    /// written before the column existed.
    pub asn: Option<u32>,
    /// Organization behind `asn`, resolved from the control plane's ASN table
    /// (`Unknown (AS<number>)` when it has no entry). The console shows it as
    /// the hover text of the AS number; `None` when `asn` is `None`.
    pub asn_name: Option<String>,
}

/// One network in the ASN traffic ranking.
#[derive(Debug, Serialize)]
pub struct TopAsn {
    /// AS number as recorded by the edge. Never 0: rows without a resolved
    /// ASN are stored as NULL and are excluded from the ranking.
    pub asn: u32,
    /// Organization name resolved by [`crate::asn`], or
    /// `Unknown (AS<number>)` when the mapping has no entry — a row is never
    /// labelled with just a number.
    pub asn_name: String,
    pub requests: i64,
}

#[derive(Debug, Serialize)]
pub struct TopPath {
    pub path: String,
    pub requests: i64,
    pub cache_hits: i64,
    pub avg_latency_ms: i64,
}

#[derive(Debug, Serialize)]
pub struct StatusCodeCount {
    pub status_code: i32,
    pub requests: i64,
}

#[derive(Debug, Serialize)]
pub struct SiteOverview {
    pub site_id: Uuid,
    pub name: String,
    pub domain: String,
    pub status: String,
    pub plan: String,
    pub requests: i64,
    pub blocked: i64,
}

#[derive(Debug, Serialize)]
pub struct SiteTrafficBucket {
    pub bucket: DateTime<Utc>,
    pub site_id: Uuid,
    pub site_domain: String,
    pub site_name: String,
    pub requests: i64,
}

#[derive(Debug, Serialize)]
pub struct TrafficBucket {
    pub bucket: DateTime<Utc>,
    pub bytes: i64,
}

/// Egress bandwidth for one window, bucketed at a fixed width. Only response
/// bytes sent to clients are counted — origin-pull traffic is never included.
#[derive(Debug, Serialize)]
pub struct Traffic {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub site_id: Option<Uuid>,
    pub step_seconds: i64,
    /// Sum of `bytes` across the whole window, i.e. the total egress.
    pub total_bytes: i64,
    pub buckets: Vec<TrafficBucket>,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/analytics/summary", get(summary))
        .route("/analytics/requests-over-time", get(requests_over_time))
        .route("/analytics/traffic", get(traffic))
        .route("/analytics/sites-over-time", get(sites_over_time))
        .route("/analytics/top-rules", get(top_rules))
        .route("/analytics/top-ips", get(top_ips))
        .route("/analytics/top-asns", get(top_asns))
        .route("/analytics/top-paths", get(top_paths))
        .route("/analytics/status-codes", get(status_codes))
        .route("/analytics/sites", get(sites_overview))
        .route("/analytics/ai-crawlers", get(ai_crawlers))
        .route("/analytics/active-visitors", get(active_visitors))
        .route("/analytics/client-types", get(client_types))
}

/// Default and bounds for the `/analytics/active-visitors` window.
const DEFAULT_ACTIVE_MINUTES: u32 = 5;
const MIN_ACTIVE_MINUTES: u32 = 1;
const MAX_ACTIVE_MINUTES: u32 = 60;

#[derive(Debug, Deserialize)]
pub struct ActiveVisitorsQuery {
    pub site_id: Option<String>,
    pub minutes: Option<u32>,
}

/// Clamps the caller-supplied window onto `1..=60` minutes.
fn clamp_active_minutes(minutes: Option<u32>) -> u32 {
    minutes
        .unwrap_or(DEFAULT_ACTIVE_MINUTES)
        .clamp(MIN_ACTIVE_MINUTES, MAX_ACTIVE_MINUTES)
}

/// Builds the active-visitors statement; the window length is a bound
/// parameter (`$n::text || ' minutes'`), never interpolated into the SQL text.
fn active_visitors_sql(site_scoped: bool) -> (String, usize) {
    let minutes_placeholder = if site_scoped { 2 } else { 1 };
    let site_clause = if site_scoped { " AND site_id = $1" } else { "" };
    let sql = format!(
        "SELECT COUNT(DISTINCT client_ip) AS active FROM access_logs \
         WHERE timestamp >= now() - (${minutes_placeholder}::text || ' minutes')::interval{site_clause}"
    );
    (sql, minutes_placeholder)
}

/// `GET /api/v1/analytics/active-visitors` (C1)
///
/// Distinct client IPs seen within the last `minutes` (default 5, clamped
/// to `1..=60`). The window value is always bound, never inlined.
async fn active_visitors(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<ActiveVisitorsQuery>,
) -> Result<Json<ActiveVisitors>, ApiError> {
    let site_id = match non_empty(&query.site_id) {
        Some(raw) => {
            let id = parse_uuid(&raw, "site id")?;
            load_site_read(&state.db, id, &current).await?;
            Some(id)
        },
        None if current.is_admin() => None,
        // Reuse the tenant visibility rules of the other endpoints.
        None => {
            let owned = site::Entity::find()
                .filter(site::Column::UserId.eq(current.id))
                .all(&state.db)
                .await?;
            match owned.len() {
                0 => {
                    return Err(ApiError::NotFound(
                        "this account does not own any site".to_string(),
                    ))
                }
                1 => Some(owned[0].id),
                _ => {
                    return Err(ApiError::BadRequest(
                        "site_id is required when the account owns more than one site".to_string(),
                    ))
                }
            }
        },
    };

    let minutes = clamp_active_minutes(query.minutes);
    let (sql, minutes_placeholder) = active_visitors_sql(site_id.is_some());
    let mut values: Vec<Value> = Vec::with_capacity(2);
    if let Some(id) = site_id {
        values.push(id.into());
    }
    values.push(Value::from(i64::from(minutes)));
    debug_assert_eq!(values.len(), minutes_placeholder);

    let rows = query_all(&state.db, &sql, values).await?;
    let active = rows
        .first()
        .map(|row| get_value::<i64>(row, "active"))
        .unwrap_or(0);
    Ok(Json(ActiveVisitors {
        active_visitors: active,
        window_minutes: minutes,
        as_of: Utc::now(),
    }))
}

/// Response of `/analytics/active-visitors`.
#[derive(Debug, Serialize)]
pub struct ActiveVisitors {
    pub active_visitors: i64,
    pub window_minutes: u32,
    pub as_of: DateTime<Utc>,
}

/// The fixed client-type classifier (C2): constant predicates only, ordered
/// mobile → ai_bots → other → desktop so later branches cannot shadow
/// earlier ones. The AI branch sits *before* `other`'s generic `bot`
/// keyword, otherwise every AI crawler would be swallowed into "other".
fn client_type_case() -> String {
    const MOBILE: [&str; 5] = ["mobile", "android", "iphone", "ipad", "ipod"];
    // AI crawler families from [`crate::api::ai_crawl::AI_BOTS`], compressed
    // into the few most distinctive, non-overlapping markers so the 30s
    // polling query stays cheap: `gpt` (GPTBot, ChatGPT-User), `claude`
    // (ClaudeBot, Claude-User), `-ai` (anthropic-ai, cohere-ai), `extended`
    // (Google-Extended, Applebot-Extended), `perplexity`. Families whose
    // only marker is the generic `bot` suffix (ccbot, bytespider, amazonbot,
    // youbot, …) are caught by `other`'s `bot` keyword instead; the two
    // Meta families (meta-externalagent, facebookexternalhit) are the known
    // gaps and land in `desktop`, pinned by the tests below.
    const AI_BOTS: [&str; 5] =
        ["gpt", "claude", "-ai", "extended", "perplexity"];
    const OTHER: [&str; 8] = [
        "bot",
        "spider",
        "crawler",
        "curl",
        "wget",
        "python",
        "go-http-client",
        "headless",
    ];
    let mut sql = String::from("CASE");
    for pattern in MOBILE {
        sql.push_str(&format!(
            " WHEN user_agent ILIKE '%{pattern}%' THEN 'mobile'"
        ));
    }
    for pattern in AI_BOTS {
        sql.push_str(&format!(
            " WHEN user_agent ILIKE '%{pattern}%' THEN 'ai_bots'"
        ));
    }
    sql.push_str(" WHEN user_agent IS NULL OR user_agent = '' THEN 'other'");
    for pattern in OTHER {
        sql.push_str(&format!(
            " WHEN user_agent ILIKE '%{pattern}%' THEN 'other'"
        ));
    }
    sql.push_str(" ELSE 'desktop' END");
    sql
}

/// Response of `/analytics/client-types`.
#[derive(Debug, Serialize)]
pub struct ClientTypes {
    pub desktop: i64,
    pub mobile: i64,
    pub ai_bots: i64,
    pub other: i64,
    pub total: i64,
    pub desktop_share: f64,
    pub mobile_share: f64,
    pub ai_bots_share: f64,
    pub other_share: f64,
}

/// share = count / total; an empty window yields 0.0 everywhere.
fn share(count: i64, total: i64) -> f64 {
    if total == 0 {
        0.0
    } else {
        count as f64 / total as f64
    }
}

/// `GET /api/v1/analytics/client-types` (C2)
///
/// Splits the window's requests into desktop / mobile / AI bots / other with
/// one grouped `CASE` query. Accepts the named `range` like `/analytics/ai-crawlers`;
/// explicit `from`/`to` win when both are sent, an unknown range is a 400.
async fn client_types(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Response, ApiError> {
    let query = match expand_range(query) {
        Ok(query) => query,
        Err(response) => return Ok(*response),
    };
    let resolved = resolve(&state, &current, &query).await?;

    let case_sql = client_type_case();
    let (where_sql, values) = resolved.filter("access_logs");
    let sql = format!(
        "SELECT {case_sql} AS kind, COUNT(*) AS requests \
         FROM access_logs WHERE {where_sql} GROUP BY kind"
    );
    let rows = query_all(&state.db, &sql, values).await?;

    let mut desktop = 0i64;
    let mut mobile = 0i64;
    let mut ai_bots = 0i64;
    let mut other = 0i64;
    for row in &rows {
        match get_value::<String>(row, "kind").as_str() {
            "desktop" => desktop = get_value::<i64>(row, "requests"),
            "mobile" => mobile = get_value::<i64>(row, "requests"),
            "ai_bots" => ai_bots = get_value::<i64>(row, "requests"),
            _ => other = get_value::<i64>(row, "requests"),
        }
    }
    let total = desktop + mobile + ai_bots + other;
    Ok(Json(ClientTypes {
        desktop,
        mobile,
        ai_bots,
        other,
        total,
        desktop_share: share(desktop, total),
        mobile_share: share(mobile, total),
        ai_bots_share: share(ai_bots, total),
        other_share: share(other, total),
    })
    .into_response())
}

/// One AI crawler family in the traffic panel.
#[derive(Debug, Serialize)]
pub struct AiCrawlerRow {
    pub bot_id: String,
    pub name: String,
    pub category: String,
    pub requests: i64,
    pub blocked: i64,
    pub last_seen: Option<DateTime<Utc>>,
}

/// Response of `/analytics/ai-crawlers`.
#[derive(Debug, Serialize)]
pub struct AiCrawlerOverview {
    pub requests: i64,
    pub blocked: i64,
    /// share = AI requests / all requests in the window, 0.0–1.0.
    pub share: f64,
    pub families: i64,
    pub rows: Vec<AiCrawlerRow>,
}

/// `GET /api/v1/analytics/ai-crawlers`
///
/// Aggregates the AI crawler families the control plane knows by matching the
/// raw user agent recorded in `access_logs`. The predicates are constants
/// from the catalogue (never user input), and the site+time index still
/// bounds the scan.
///
/// Accepts the named `range` in addition to explicit `from`/`to` (C5): the
/// named window is converted to the same from/to pair an explicit call would
/// send, so `?range=7d` and an equivalent `from`/`to` return identical
/// numbers. Explicit `from`/`to` win when both are given; an unknown range is
/// a 400 `invalid_range`, not a silent fallback to the default window (the
/// silent-ignore bug was L2-003/L4-001).
async fn ai_crawlers(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Response, ApiError> {
    let query = match expand_range(query) {
        Ok(query) => query,
        Err(response) => return Ok((*response).into_response()),
    };
    let resolved = resolve(&state, &current, &query).await?;
    let (case_sql, filter_sql) = ai_crawler_predicates();
    let (where_sql, mut values) = resolved.filter("access_logs");
    let limit_placeholder = resolved.next_placeholder();
    values.push(Value::from(resolved.limit));

    let sql = format!(
        "SELECT {case_sql} AS bot_id, \
                COUNT(*) AS requests, \
                MAX(timestamp) AS last_seen \
         FROM access_logs WHERE {where_sql} AND ({filter_sql}) \
         GROUP BY bot_id ORDER BY requests DESC LIMIT ${limit_placeholder}"
    );
    let rows = query_all(&state.db, &sql, values).await?;

    // Blocked counts come from the AI bot events the data plane emits, not
    // from every 403/429 an AI user agent happened to receive: an origin's
    // own 403 is not our block, and counting it would inflate the panel.
    let (event_where, event_values) = resolved.filter("security_events");
    let blocked_sql = format!(
        "SELECT rule_name, COUNT(*) AS blocked FROM security_events \
         WHERE {event_where} AND event_type = 'ai_bot' GROUP BY rule_name"
    );
    let blocked_rows = query_all(&state.db, &blocked_sql, event_values).await?;
    let mut blocked_by_bot: HashMap<String, i64> = HashMap::new();
    for row in &blocked_rows {
        let rule_name = get_value::<String>(row, "rule_name");
        // The data plane labels the event `AI crawler: <family id>`.
        let bot_id = rule_name
            .strip_prefix("AI crawler: ")
            .unwrap_or(&rule_name)
            .to_string();
        let count = get_value::<i64>(row, "blocked");
        *blocked_by_bot.entry(bot_id).or_insert(0) += count;
    }

    let mut total = 0i64;
    let mut blocked = 0i64;
    let mut by_family: Vec<AiCrawlerRow> = rows
        .iter()
        .map(|row| {
            let bot_id = get_value::<String>(row, "bot_id");
            let bot = crate::api::ai_crawl::find_bot(&bot_id);
            let requests = get_value::<i64>(row, "requests");
            let family_blocked =
                blocked_by_bot.get(&bot_id).copied().unwrap_or(0);
            total += requests;
            blocked += family_blocked;
            AiCrawlerRow {
                name: bot
                    .map_or_else(|| bot_id.clone(), |bot| bot.name.to_string()),
                category: bot.map_or_else(
                    || "other".to_string(),
                    |bot| bot.category.to_string(),
                ),
                bot_id,
                requests,
                blocked: family_blocked,
                last_seen: try_get::<DateTime<Utc>>(row, "last_seen"),
            }
        })
        .collect();

    // Share against every request in the same window, not just the matched
    // rows: "AI crawlers are 3% of traffic" is the number an operator acts on.
    let (all_where, all_values) = resolved.filter("access_logs");
    let all_sql = format!(
        "SELECT COUNT(*) AS requests FROM access_logs WHERE {all_where}"
    );
    let all_rows = query_all(&state.db, &all_sql, all_values).await?;
    let window_requests = all_rows
        .first()
        .map(|row| get_value::<i64>(row, "requests"))
        .unwrap_or(0);

    by_family.shrink_to_fit();
    Ok(Json(AiCrawlerOverview {
        requests: total,
        blocked,
        share: if window_requests == 0 {
            0.0
        } else {
            total as f64 / window_requests as f64
        },
        families: by_family.len() as i64,
        rows: by_family,
    })
    .into_response())
}

/// Builds the `CASE` that names a family and the `WHERE` that restricts the
/// scan to AI user agents.
fn ai_crawler_predicates() -> (String, String) {
    let mut case_sql = String::from("CASE");
    let mut filter_sql = String::new();
    for bot in crate::api::ai_crawl::AI_BOTS {
        for pattern in bot.ua_substrings {
            case_sql.push_str(&format!(
                " WHEN user_agent ILIKE '%{pattern}%' THEN '{}'",
                bot.id
            ));
            if !filter_sql.is_empty() {
                filter_sql.push_str(" OR ");
            }
            filter_sql.push_str(&format!("user_agent ILIKE '%{pattern}%'"));
        }
    }
    case_sql.push_str(" ELSE 'other' END");
    (case_sql, filter_sql)
}

/// Validates the incoming range and resolves tenant visibility.
async fn resolve(
    state: &AppState,
    current: &AuthUser,
    query: &RangeQuery,
) -> Result<Resolved, ApiError> {
    let site_id = match non_empty(&query.site_id) {
        Some(raw) => {
            let id = parse_uuid(&raw, "site id")?;
            // `load_site_read` returns 404 for sites the caller may not see.
            load_site_read(&state.db, id, current).await?;
            Some(id)
        },
        None if current.is_admin() => None,
        None => {
            // Non-admins may still see everything they own; pick the single site
            // when they only have one, otherwise require the parameter.
            let owned = site::Entity::find()
                .filter(site::Column::UserId.eq(current.id))
                .all(&state.db)
                .await?;
            match owned.len() {
                0 => {
                    return Err(ApiError::NotFound(
                        "this account does not own any site".to_string(),
                    ))
                }
                1 => Some(owned[0].id),
                _ => {
                    return Err(ApiError::BadRequest(
                        "site_id is required when the account owns more than one site".to_string(),
                    ))
                }
            }
        },
    };
    resolve_range(query, site_id)
}

/// Validates from/to/interval/limit. Site visibility is decided by the caller
/// so endpoints that aggregate across sites (rather than requiring one) can
/// reuse the same window checks.
fn resolve_range(
    query: &RangeQuery,
    site_id: Option<Uuid>,
) -> Result<Resolved, ApiError> {
    let to = match parse_optional_datetime(&query.to, "to")? {
        Some(instant) => instant,
        None => Utc::now(),
    };
    let from = match parse_optional_datetime(&query.from, "from")? {
        Some(instant) => instant,
        None => to - Duration::hours(DEFAULT_WINDOW_HOURS),
    };
    if from >= to {
        return Err(ApiError::BadRequest(
            "'from' must be earlier than 'to'".to_string(),
        ));
    }
    if from < to - Duration::days(MAX_WINDOW_DAYS) {
        return Err(ApiError::BadRequest(format!(
            "the analytics window may not exceed {MAX_WINDOW_DAYS} days"
        )));
    }

    let interval = query.interval.trim().to_lowercase();
    if !INTERVALS.contains(&interval.as_str()) {
        return Err(ApiError::BadRequest(format!(
            "interval must be one of {}",
            INTERVALS.join(", ")
        )));
    }

    let limit = query.limit.clamp(1, MAX_LIMIT);

    Ok(Resolved {
        site_id,
        from,
        to,
        interval,
        limit,
    })
}

/// Seconds covered by one `date_trunc` bucket.
fn bucket_seconds(interval: &str) -> i64 {
    match interval {
        "minute" => 60,
        "hour" => 3_600,
        "day" => 86_400,
        _ => 604_800, // week
    }
}

/// `GET /api/v1/analytics/summary`
async fn summary(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Json<Summary>, ApiError> {
    let resolved = resolve(&state, &current, &query).await?;

    let (access_where, access_values) = resolved.filter("access_logs");
    let access_sql = format!(
        "SELECT COUNT(*) AS requests, \
                COUNT(DISTINCT client_ip) AS unique_ips, \
                COUNT(*) FILTER (WHERE cache_status = 'hit') AS cache_hits, \
                COUNT(*) FILTER (WHERE cache_status IN \
                    ('hit', 'miss', 'expired', 'stale', 'stale-updating', \
                     'revalidated', 'revalidated-nocache')) AS cache_participating, \
                COALESCE(SUM(response_size) FILTER (WHERE cache_status = 'hit'), 0)::BIGINT AS cache_saved_bytes, \
                COALESCE(AVG(total_latency_ms), 0)::BIGINT AS avg_latency_ms, \
                COALESCE(MAX(total_latency_ms), 0)::BIGINT AS max_latency_ms, \
                COUNT(*) FILTER (WHERE status_code >= 400 AND status_code < 500) AS client_errors, \
                COUNT(*) FILTER (WHERE status_code >= 500) AS server_errors \
         FROM access_logs WHERE {access_where}"
    );
    let access = query_all(&state.db, &access_sql, access_values)
        .await?
        .into_iter()
        .next();

    let (event_where, event_values) = resolved.filter("security_events");
    let event_sql = format!(
        "SELECT COUNT(*) AS security_events, \
                COUNT(*) FILTER (WHERE action = 'block') AS blocked_requests, \
                COUNT(DISTINCT client_ip) AS distinct_attackers, \
                COUNT(DISTINCT rule_id) AS rules_triggered \
         FROM security_events WHERE {event_where}"
    );
    let events = query_all(&state.db, &event_sql, event_values)
        .await?
        .into_iter()
        .next();

    let requests: i64 = read(&access, "requests");
    let cache_hits: i64 = read(&access, "cache_hits");
    // Hit rate over cache-participating requests only: traffic that never
    // consulted the cache (other sites, scanner noise, plugin answers,
    // cache disabled) would otherwise dilute the ratio toward zero.
    let cache_participating: i64 = read(&access, "cache_participating");
    let cache_hit_rate = if cache_participating > 0 {
        cache_hits as f64 / cache_participating as f64
    } else {
        0.0
    };

    Ok(Json(Summary {
        from: resolved.from,
        to: resolved.to,
        site_id: resolved.site_id,
        requests,
        unique_ips: read(&access, "unique_ips"),
        cache_hits,
        cache_hit_rate,
        cache_saved_bytes: read(&access, "cache_saved_bytes"),
        avg_latency_ms: read(&access, "avg_latency_ms"),
        max_latency_ms: read(&access, "max_latency_ms"),
        client_errors: read(&access, "client_errors"),
        server_errors: read(&access, "server_errors"),
        security_events: read(&events, "security_events"),
        blocked_requests: read(&events, "blocked_requests"),
        distinct_attackers: read(&events, "distinct_attackers"),
        rules_triggered: read(&events, "rules_triggered"),
    }))
}

/// `GET /api/v1/analytics/requests-over-time`
async fn requests_over_time(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Json<Vec<TimeBucket>>, ApiError> {
    let resolved = resolve(&state, &current, &query).await?;

    // Reject ranges that would produce an absurd number of buckets before
    // touching the database.
    let span = (resolved.to - resolved.from).num_seconds().max(1);
    if span / bucket_seconds(&resolved.interval) > MAX_BUCKETS {
        return Err(ApiError::BadRequest(format!(
            "the requested range would produce too many {0} buckets; widen the interval",
            resolved.interval
        )));
    }

    // The interval is validated against a fixed whitelist above, so it is safe
    // to inline; binding it would make PostgreSQL infer `unknown` for the type.
    let interval = &resolved.interval;
    let (access_where, values) = resolved.filter("access_logs");
    let (event_where, _) = resolved.filter("security_events");
    let sql = format!(
        "WITH traffic AS (SELECT date_trunc('{interval}', timestamp) AS bucket, \
                COUNT(*) AS requests, \
                COUNT(*) FILTER (WHERE cache_status = 'hit') AS cache_hits, \
                COALESCE(SUM(response_size) FILTER (WHERE cache_status = 'hit'), 0)::BIGINT AS cache_saved_bytes, \
                COUNT(*) FILTER (WHERE status_code >= 400 AND status_code < 500) AS client_errors, \
                COUNT(*) FILTER (WHERE status_code >= 500) AS server_errors, \
                COALESCE(AVG(total_latency_ms), 0)::BIGINT AS avg_latency_ms, \
                COALESCE(PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY total_latency_ms), 0)::BIGINT AS p50_latency_ms, \
                COALESCE(PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY total_latency_ms), 0)::BIGINT AS p90_latency_ms, \
                COALESCE(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY total_latency_ms), 0)::BIGINT AS p99_latency_ms \
         FROM access_logs WHERE {access_where} GROUP BY bucket), \
         blocks AS ( \
             SELECT date_trunc('{interval}', timestamp) AS bucket, COUNT(*) AS blocked \
             FROM security_events WHERE {event_where} AND action = 'block' GROUP BY bucket \
         ) \
         SELECT bucket, traffic.requests, traffic.cache_hits, traffic.cache_saved_bytes, \
                traffic.client_errors, traffic.server_errors, traffic.avg_latency_ms, \
                traffic.p50_latency_ms, traffic.p90_latency_ms, traffic.p99_latency_ms, blocks.blocked \
         FROM traffic FULL JOIN blocks USING (bucket) ORDER BY 1 ASC"
    );

    let rows = query_all(&state.db, &sql, values).await?;
    Ok(Json(
        rows.iter()
            .map(|row| TimeBucket {
                bucket: get_value::<DateTime<Utc>>(row, "bucket"),
                requests: get_value::<i64>(row, "requests"),
                cache_hits: get_value::<i64>(row, "cache_hits"),
                cache_saved_bytes: get_value::<i64>(row, "cache_saved_bytes"),
                client_errors: get_value::<i64>(row, "client_errors"),
                server_errors: get_value::<i64>(row, "server_errors"),
                avg_latency_ms: get_value::<i64>(row, "avg_latency_ms"),
                p50_latency_ms: get_value::<i64>(row, "p50_latency_ms"),
                p90_latency_ms: get_value::<i64>(row, "p90_latency_ms"),
                p99_latency_ms: get_value::<i64>(row, "p99_latency_ms"),
                blocked: get_value::<i64>(row, "blocked"),
            })
            .collect(),
    ))
}

/// `GET /api/v1/analytics/traffic` — egress bytes per fixed-width bucket.
///
/// `response_size` records the bytes streamed to the client, so summing it
/// measures outbound traffic only; upstream (origin-pull) bytes are never
/// recorded and cannot leak into the totals.
async fn traffic(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<TrafficQuery>,
) -> Result<Json<Traffic>, ApiError> {
    // Site visibility and the from/to window are validated by `resolve`; the
    // interval/limit fields it also fills in do not apply to this endpoint.
    let range = RangeQuery {
        site_id: query.site_id,
        from: query.from,
        to: query.to,
        range: None,
        interval: default_interval(),
        limit: default_limit(),
    };
    let resolved = resolve(&state, &current, &range).await?;

    if !TRAFFIC_STEPS.contains(&query.step) {
        return Err(ApiError::BadRequest(format!(
            "step must be one of {}",
            TRAFFIC_STEPS.map(|s| s.to_string()).join(", ")
        )));
    }
    let span = (resolved.to - resolved.from).num_seconds().max(1);
    if span / query.step > MAX_BUCKETS {
        return Err(ApiError::BadRequest(format!(
            "the requested range would produce too many {0}s buckets; widen the step",
            query.step
        )));
    }

    // `step` comes from the validated whitelist above, so inlining it is safe.
    let (where_sql, values) = resolved.filter("access_logs");
    let sql = format!(
        "SELECT to_timestamp(floor(extract(epoch FROM timestamp) / {0}) * {0}) AS bucket, \
                COALESCE(SUM(response_size), 0)::BIGINT AS bytes \
         FROM access_logs WHERE {where_sql} \
         GROUP BY bucket ORDER BY bucket ASC",
        query.step
    );

    let rows = query_all(&state.db, &sql, values).await?;
    let mut total_bytes: i64 = 0;
    let mut buckets = Vec::with_capacity(rows.len());
    for row in &rows {
        let bytes = get_value::<i64>(row, "bytes");
        total_bytes += bytes;
        buckets.push(TrafficBucket {
            bucket: try_get::<DateTime<Utc>>(row, "bucket")
                .unwrap_or_else(Utc::now),
            bytes,
        });
    }

    Ok(Json(Traffic {
        from: resolved.from,
        to: resolved.to,
        site_id: resolved.site_id,
        step_seconds: query.step,
        total_bytes,
        buckets,
    }))
}

/// `GET /api/v1/analytics/sites-over-time` — request volume over time for the
/// busiest sites, one series per site, for the dashboard's multi-line chart.
///
/// Unlike the aggregate endpoints this one stays meaningful without a site
/// filter even for accounts owning several sites: no filter scopes to every
/// site the caller may see, restricted to the top [`TOP_SITES_LIMIT`] sites by
/// in-window traffic so the chart stays readable.
async fn sites_over_time(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Json<Vec<SiteTrafficBucket>>, ApiError> {
    let site_id = match non_empty(&query.site_id) {
        Some(raw) => {
            let id = parse_uuid(&raw, "site id")?;
            load_site_read(&state.db, id, &current).await?;
            Some(id)
        },
        None => None,
    };
    let resolved = resolve_range(&query, site_id)?;

    let span = (resolved.to - resolved.from).num_seconds().max(1);
    if span / bucket_seconds(&resolved.interval) > MAX_BUCKETS {
        return Err(ApiError::BadRequest(format!(
            "the requested range would produce too many {0} buckets; widen the interval",
            resolved.interval
        )));
    }

    let (mut where_sql, mut where_values) = resolved.filter("a");
    if resolved.site_id.is_none() && !current.is_admin() {
        // Non-admins only see their own sites.
        let user_placeholder = where_values.len() + 1;
        where_sql.push_str(&format!(" AND s.user_id = ${user_placeholder}"));
        where_values.push(current.id.into());
    }

    // Pass 1: the top sites by total in-window traffic.
    let limit_placeholder = where_values.len() + 1;
    let mut values = where_values.clone();
    values.push(TOP_SITES_LIMIT.into());
    let top_sql = format!(
        "SELECT a.site_id, s.domain AS site_domain, s.name AS site_name \
         FROM access_logs a JOIN sites s ON s.id = a.site_id \
         WHERE {where_sql} \
         GROUP BY a.site_id, s.domain, s.name \
         ORDER BY COUNT(*) DESC, s.domain ASC \
         LIMIT ${limit_placeholder}"
    );
    let top_rows = query_all(&state.db, &top_sql, values).await?;
    let top: Vec<(Uuid, String, String)> = top_rows
        .iter()
        .map(|row| {
            (
                get_value::<Uuid>(row, "site_id"),
                get_value::<String>(row, "site_domain"),
                get_value::<String>(row, "site_name"),
            )
        })
        .collect();
    if top.is_empty() {
        return Ok(Json(Vec::new()));
    }

    // Pass 2: the bucketed series for those sites only.
    let interval = resolved.interval.clone();
    let where_count = where_values.len();
    let mut in_clause = String::new();
    for index in 0..top.len() {
        if index > 0 {
            in_clause.push_str(", ");
        }
        in_clause.push_str(&format!("${}", where_count + index + 1));
    }
    let sql = format!(
        "SELECT date_trunc('{interval}', a.timestamp) AS bucket, \
                a.site_id, s.domain AS site_domain, s.name AS site_name, \
                COUNT(*) AS requests \
         FROM access_logs a JOIN sites s ON s.id = a.site_id \
         WHERE {where_sql} AND a.site_id IN ({in_clause}) \
         GROUP BY bucket, a.site_id, s.domain, s.name \
         ORDER BY bucket ASC"
    );
    let mut values = where_values;
    for (id, _, _) in &top {
        values.push((*id).into());
    }

    let rows = query_all(&state.db, &sql, values).await?;
    Ok(Json(
        rows.iter()
            .map(|row| SiteTrafficBucket {
                bucket: try_get::<DateTime<Utc>>(row, "bucket")
                    .unwrap_or_else(Utc::now),
                site_id: get_value::<Uuid>(row, "site_id"),
                site_domain: get_value::<String>(row, "site_domain"),
                site_name: get_value::<String>(row, "site_name"),
                requests: get_value::<i64>(row, "requests"),
            })
            .collect(),
    ))
}

/// Statement for `top-rules`.
///
/// D19: the row cap is a *bound parameter* (`LIMIT $n`), never interpolated
/// into the SQL text — `sea_orm::Statement::from_sql_and_values` (via
/// [`query_all`]) sends it out of band, so no code path can turn the limit
/// into SQL. `resolved.bound_limit()` is the only source of the value and it
/// clamps again, keeping the "value came from a query string" precondition
/// local to one function instead of relying on every caller's `format!`.
fn top_rules_sql(resolved: &Resolved) -> (String, Vec<Value>) {
    let (where_sql, mut values) = resolved.filter("security_events");
    let placeholder = resolved.next_placeholder();
    values.push(Value::from(resolved.bound_limit()));
    let sql = format!(
        "SELECT COALESCE(rule_id, 'unknown') AS rule_id, \
                COALESCE(rule_name, '') AS rule_name, \
                action, \
                COUNT(*) AS hits, \
                COUNT(DISTINCT client_ip) AS unique_ips \
         FROM security_events WHERE {where_sql} \
         GROUP BY rule_id, rule_name, action \
         ORDER BY hits DESC, rule_id ASC \
         LIMIT ${placeholder}"
    );
    (sql, values)
}

/// Statement for `top-paths`; see [`top_rules_sql`] for the bound-limit rule.
fn top_paths_sql(resolved: &Resolved) -> (String, Vec<Value>) {
    let (where_sql, mut values) = resolved.filter("access_logs");
    let placeholder = resolved.next_placeholder();
    values.push(Value::from(resolved.bound_limit()));
    let sql = format!(
        "SELECT COALESCE(path, '/') AS path, \
                COUNT(*) AS requests, \
                COUNT(*) FILTER (WHERE cache_status = 'hit') AS cache_hits, \
                COALESCE(AVG(total_latency_ms), 0)::BIGINT AS avg_latency_ms \
         FROM access_logs WHERE {where_sql} \
         GROUP BY path ORDER BY requests DESC LIMIT ${placeholder}"
    );
    (sql, values)
}

/// `GET /api/v1/analytics/top-rules`
async fn top_rules(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Json<Vec<TopRule>>, ApiError> {
    let resolved = resolve(&state, &current, &query).await?;
    let (sql, values) = top_rules_sql(&resolved);

    let rows = query_all(&state.db, &sql, values).await?;
    Ok(Json(
        rows.iter()
            .map(|row| TopRule {
                rule_id: get_value::<String>(row, "rule_id"),
                rule_name: get_value::<String>(row, "rule_name"),
                action: get_value::<String>(row, "action"),
                hits: get_value::<i64>(row, "hits"),
                unique_ips: get_value::<i64>(row, "unique_ips"),
            })
            .collect(),
    ))
}

/// Both rankings count block events. Traffic ranks by requests, while the
/// threat ranking ranks by blocks and can include IPs with no access logs.
fn top_ips_sql(
    resolved: &Resolved,
    blocked_only: bool,
) -> (String, Vec<Value>) {
    let (access_where, mut values) = resolved.filter("access_logs");
    let placeholder = resolved.next_placeholder();
    values.push(Value::from(resolved.bound_limit()));

    let (event_where, _) = resolved.filter("security_events");
    let sql = if blocked_only {
        format!(
            "WITH blocked_ips AS ( \
                 SELECT client_ip, COUNT(*) AS blocked, \
                        MAX(country_code) AS country_code, \
                        (ARRAY_AGG(site_id ORDER BY timestamp DESC))[1] AS top_site_id \
                 FROM security_events WHERE {event_where} AND action = 'block' \
                 GROUP BY client_ip \
             ) \
             SELECT blocked_ips.client_ip, \
                    COALESCE(traffic.country_code, blocked_ips.country_code) AS country_code, \
                    traffic.requests, blocked_ips.blocked, \
                    COALESCE(traffic.top_site_id, blocked_ips.top_site_id) AS top_site_id, \
                    traffic.asn \
             FROM blocked_ips CROSS JOIN LATERAL ( \
                 SELECT MAX(country_code) AS country_code, COUNT(*) AS requests, \
                        (ARRAY_AGG(site_id ORDER BY timestamp DESC))[1] AS top_site_id, \
                        MAX(CASE WHEN asn > 0 AND asn <= {MAX_ASN} THEN asn END) AS asn \
                 FROM access_logs WHERE {access_where} AND access_logs.client_ip = blocked_ips.client_ip \
             ) AS traffic \
             ORDER BY blocked_ips.blocked DESC, traffic.requests DESC, blocked_ips.client_ip ASC \
             LIMIT ${placeholder}"
        )
    } else {
        format!(
            "WITH traffic AS ( \
                 SELECT client_ip, MAX(country_code) AS country_code, COUNT(*) AS requests, \
                        (ARRAY_AGG(site_id ORDER BY timestamp DESC))[1] AS top_site_id, \
                        MAX(CASE WHEN asn > 0 AND asn <= {MAX_ASN} THEN asn END) AS asn \
                 FROM access_logs WHERE {access_where} \
                 GROUP BY client_ip ORDER BY requests DESC, client_ip ASC LIMIT ${placeholder} \
             ), blocks AS ( \
                 SELECT security_events.client_ip, COUNT(*) AS blocked \
                 FROM security_events JOIN traffic USING (client_ip) \
                 WHERE {event_where} AND action = 'block' GROUP BY security_events.client_ip \
             ) \
             SELECT traffic.*, COALESCE(blocks.blocked, 0) AS blocked \
             FROM traffic LEFT JOIN blocks USING (client_ip) \
             ORDER BY traffic.requests DESC, traffic.client_ip ASC"
        )
    };
    (sql, values)
}

/// `GET /api/v1/analytics/top-ips`
async fn top_ips(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<TopIpsQuery>,
) -> Result<Response, ApiError> {
    let blocked_only = match parse_blocked_only(query.blocked_only) {
        Ok(blocked_only) => blocked_only,
        Err(response) => return Ok(*response),
    };
    let resolved = resolve(&state, &current, &query.range).await?;
    let (sql, values) = top_ips_sql(&resolved, blocked_only);

    let rows = query_all(&state.db, &sql, values).await?;
    Ok(Json(
        rows.iter()
            .map(|row| {
                // BIGINT → u32 like `top_asn`: a value outside the unsigned
                // 32-bit range or 0 is not a network and must not be shown as
                // a different, plausible-looking one.
                let asn = try_get::<i64>(row, "asn")
                    .and_then(|asn| u32::try_from(asn).ok())
                    .filter(|asn| *asn != 0);
                TopIp {
                    client_ip: get_value::<String>(row, "client_ip"),
                    country_code: try_get::<String>(row, "country_code"),
                    requests: get_value::<i64>(row, "requests"),
                    blocked: get_value::<i64>(row, "blocked"),
                    top_site_id: try_get::<Uuid>(row, "top_site_id"),
                    asn,
                    asn_name: asn.map(crate::asn::display_name),
                }
            })
            .collect::<Vec<_>>(),
    )
    .into_response())
}

/// AS numbers are unsigned 32-bit, so anything outside `1..=u32::MAX` is not a
/// network: 0 means "not resolved" (ingestion stores that as NULL) and a larger
/// value cannot come from the agent's protocol field. Kept as one constant so
/// the SQL filter and [`top_asn`]'s conversion cannot drift apart.
const MAX_ASN: i64 = u32::MAX as i64;

/// Statement for `top-asns`; see [`top_rules_sql`] for the bound-limit rule.
///
/// The validity filter is part of the statement, not the row mapper: `LIMIT`
/// must count *valid* networks, otherwise a window dominated by legacy rows
/// (AS0, an out-of-range value written by hand) would answer fewer than
/// `limit` rows. `asn IS NOT NULL` keeps the partial index
/// `idx_access_logs_asn_site_time` applicable; `asn > 0 AND asn <= MAX_ASN`
/// is the same range [`top_asn`] accepts. `MAX_ASN` is a compile-time constant,
/// never caller input, so interpolating it adds no injection surface. `asn ASC`
/// breaks ties deterministically so identical polls do not reshuffle the table.
fn top_asns_sql(resolved: &Resolved) -> (String, Vec<Value>) {
    let (where_sql, mut values) = resolved.filter("access_logs");
    let placeholder = resolved.next_placeholder();
    values.push(Value::from(resolved.bound_limit()));

    let sql = format!(
        "SELECT asn, COUNT(*) AS requests \
         FROM access_logs WHERE {where_sql} \
           AND asn IS NOT NULL AND asn > 0 AND asn <= {MAX_ASN} \
         GROUP BY asn ORDER BY requests DESC, asn ASC LIMIT ${placeholder}"
    );
    (sql, values)
}

/// Maps one aggregated row onto the API row.
///
/// `asn` comes back as BIGINT, so it is converted explicitly rather than
/// truncated: a value outside the unsigned 32-bit range cannot be a real AS
/// number and must never be shown as a different, plausible-looking network.
///
/// This is a backstop, not the page-shaping filter: [`top_asns_sql`] already
/// restricts the aggregate to `1..=MAX_ASN`, so every row the statement
/// returns is accepted here and `LIMIT` is never under-filled. The check stays
/// because a future statement change must not be able to smuggle a bogus ASN
/// into the response.
fn top_asn(asn: i64, requests: i64) -> Option<TopAsn> {
    let asn = u32::try_from(asn).ok().filter(|asn| *asn != 0)?;
    Some(TopAsn {
        asn,
        asn_name: crate::asn::display_name(asn),
        requests,
    })
}

/// Builds the response rows from the aggregated `(asn, requests)` pairs.
///
/// Split from the handler so the range check and the name fallback are
/// testable without a database; an empty window is an empty vector, which is
/// the documented "no traffic" answer rather than an error. The statement
/// already filters the range (see [`top_asns_sql`]), so the filter here cannot
/// shrink a page below the requested `limit`.
fn top_asn_rows(pairs: impl IntoIterator<Item = (i64, i64)>) -> Vec<TopAsn> {
    pairs
        .into_iter()
        .filter_map(|(asn, requests)| top_asn(asn, requests))
        .collect()
}

/// `GET /api/v1/analytics/top-asns`
///
/// Networks ranked by request count inside the same window and site scope as
/// every other analytics endpoint (`site_id`, `from`, `to`, `range`,
/// `limit`). Rows whose ASN is unknown — an address the agent's GeoIP
/// database could not map, a private address, or a log written before the
/// column existed — are not part of the ranking.
async fn top_asns(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Json<Vec<TopAsn>>, ApiError> {
    let resolved = resolve(&state, &current, &query).await?;
    let (sql, values) = top_asns_sql(&resolved);

    let rows = query_all(&state.db, &sql, values).await?;
    Ok(Json(top_asn_rows(rows.iter().map(|row| {
        (
            get_value::<i64>(row, "asn"),
            get_value::<i64>(row, "requests"),
        )
    }))))
}

/// `GET /api/v1/analytics/top-paths`
async fn top_paths(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Json<Vec<TopPath>>, ApiError> {
    let resolved = resolve(&state, &current, &query).await?;
    let (sql, values) = top_paths_sql(&resolved);

    let rows = query_all(&state.db, &sql, values).await?;
    Ok(Json(
        rows.iter()
            .map(|row| TopPath {
                path: get_value::<String>(row, "path"),
                requests: get_value::<i64>(row, "requests"),
                cache_hits: get_value::<i64>(row, "cache_hits"),
                avg_latency_ms: get_value::<i64>(row, "avg_latency_ms"),
            })
            .collect(),
    ))
}

/// `GET /api/v1/analytics/status-codes`
async fn status_codes(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Json<Vec<StatusCodeCount>>, ApiError> {
    let resolved = resolve(&state, &current, &query).await?;
    let (where_sql, values) = resolved.filter("access_logs");

    let sql = format!(
        "SELECT status_code, COUNT(*) AS requests \
         FROM access_logs WHERE {where_sql} AND status_code IS NOT NULL \
         GROUP BY status_code ORDER BY status_code ASC"
    );

    let rows = query_all(&state.db, &sql, values).await?;
    Ok(Json(
        rows.iter()
            .map(|row| StatusCodeCount {
                status_code: get_value::<i32>(row, "status_code"),
                requests: get_value::<i64>(row, "requests"),
            })
            .collect(),
    ))
}

/// Response envelope of `GET /api/v1/analytics/sites`.
#[derive(Serialize)]
struct SitesOverviewResponse {
    sites: Vec<SiteOverview>,
    /// True when the global view listed more sites than
    /// [`SITES_OVERVIEW_CAP`]; only the newest sites are included.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    truncated: bool,
}

/// `GET /api/v1/analytics/sites` — traffic per site, used by the home page.
async fn sites_overview(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<RangeQuery>,
) -> Result<Json<SitesOverviewResponse>, ApiError> {
    let resolved = resolve(&state, &current, &query).await?;

    let mut sites = match resolved.site_id {
        Some(id) => vec![load_site_read(&state.db, id, &current).await?],
        None => {
            site::Entity::find()
                .order_by_desc(site::Column::CreatedAt)
                .limit(SITES_OVERVIEW_CAP as u64 + 1)
                .all(&state.db)
                .await?
        },
    };
    // One extra row fetched tells truncation apart from an exact fit
    // without a second (count) query.
    let truncated = sites.len() > SITES_OVERVIEW_CAP;
    if truncated {
        sites.truncate(SITES_OVERVIEW_CAP);
    }

    // Two grouped counts over the window — traffic from the access log and
    // blocked traffic from the security event log — merged onto the site list
    // in one pass, instead of a correlated subquery pair per site.
    let (access_where, access_values) = resolved.filter("access_logs");
    let access_sql = format!(
        "SELECT site_id, COUNT(*) AS requests \
         FROM access_logs WHERE {access_where} AND site_id IS NOT NULL \
         GROUP BY site_id"
    );
    let requests_by_site: std::collections::HashMap<Uuid, i64> =
        query_all(&state.db, &access_sql, access_values)
            .await?
            .into_iter()
            .map(|row| {
                (
                    get_value::<Uuid>(&row, "site_id"),
                    get_value::<i64>(&row, "requests"),
                )
            })
            .collect();

    let (event_where, event_values) = resolved.filter("security_events");
    let event_sql = format!(
        "SELECT site_id, COUNT(*) AS blocked \
         FROM security_events WHERE {event_where} AND action = 'block' \
             AND site_id IS NOT NULL \
         GROUP BY site_id"
    );
    let blocked_by_site: std::collections::HashMap<Uuid, i64> =
        query_all(&state.db, &event_sql, event_values)
            .await?
            .into_iter()
            .map(|row| {
                (
                    get_value::<Uuid>(&row, "site_id"),
                    get_value::<i64>(&row, "blocked"),
                )
            })
            .collect();

    let out = sites
        .into_iter()
        .map(|row| SiteOverview {
            site_id: row.id,
            name: row.name,
            domain: row.domain,
            status: row.status,
            plan: row.plan,
            requests: requests_by_site.get(&row.id).copied().unwrap_or(0),
            blocked: blocked_by_site.get(&row.id).copied().unwrap_or(0),
        })
        .collect();

    Ok(Json(SitesOverviewResponse {
        sites: out,
        truncated,
    }))
}

/// Reads a column, falling back to the type's default when the aggregate
/// produced no row (which happens for an empty window).
fn read<T>(row: &Option<sea_orm::QueryResult>, column: &str) -> T
where
    T: TryGetable + Default,
{
    match row {
        Some(row) => get_value::<T>(row, column),
        None => T::default(),
    }
}

/// Reads a column from a row that is guaranteed to exist.
fn get_value<T>(row: &sea_orm::QueryResult, column: &str) -> T
where
    T: TryGetable + Default,
{
    row.try_get::<T>("", column).unwrap_or_default()
}

/// Same as [`get_value`] but without the default fallback, for nullable columns.
fn try_get<T>(row: &sea_orm::QueryResult, column: &str) -> Option<T>
where
    T: TryGetable,
{
    row.try_get::<T>("", column).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolved(site_id: Option<Uuid>) -> Resolved {
        Resolved {
            site_id,
            from: Utc::now() - Duration::hours(1),
            to: Utc::now(),
            interval: "hour".to_string(),
            limit: 10,
        }
    }

    #[test]
    fn filter_placeholders_shift_with_the_site_scope() {
        let open = resolved(None);
        let (sql, values) = open.filter("access_logs");
        assert_eq!(
            sql,
            "access_logs.timestamp >= $1 AND access_logs.timestamp < $2"
        );
        assert_eq!(values.len(), 2);
        assert_eq!(open.next_placeholder(), 3);

        let scoped = resolved(Some(Uuid::new_v4()));
        let (sql, values) = scoped.filter("access_logs");
        assert!(sql.ends_with("AND site_id = $3"));
        assert_eq!(values.len(), 3);
        assert_eq!(scoped.next_placeholder(), 4);
    }

    /// C5/L4-001: the named windows map onto the exact hour counts an
    /// explicit from/to pair would produce, and anything else is rejected so
    /// the handler can answer 400 `invalid_range` instead of silently
    /// falling back to the default 24h window (the L2-003 bug).
    #[test]
    fn named_ranges_map_to_their_window_lengths() {
        assert_eq!(Some(24), range_window_hours("24h"));
        assert_eq!(Some(7 * 24), range_window_hours("7d"));
        assert_eq!(Some(30 * 24), range_window_hours("30d"));
        // Case and padding are tolerated; wrong values are not.
        assert_eq!(Some(24), range_window_hours(" 24H "));
        for invalid in ["", "1h", "7w", "30", "yesterday", "24d; drop table"] {
            assert!(
                range_window_hours(invalid).is_none(),
                "{invalid:?} must not be accepted"
            );
        }
    }

    /// D19: the `LIMIT` never appears as a literal in the SQL text — it is
    /// always a `$n` placeholder with the value bound separately. This is the
    /// regression guard for the `format!("LIMIT {limit}")` shape.
    #[test]
    fn top_endpoints_bind_the_limit_instead_of_interpolating_it() {
        for resolved in [resolved(None), resolved(Some(Uuid::new_v4()))] {
            for (sql, values) in [
                top_paths_sql(&resolved),
                top_rules_sql(&resolved),
                top_ips_sql(&resolved, false),
                top_ips_sql(&resolved, true),
                top_asns_sql(&resolved),
            ] {
                let placeholder =
                    format!("LIMIT ${}", resolved.next_placeholder());
                assert!(
                    sql.ends_with(&placeholder)
                        || sql.contains(&format!("{placeholder} )")),
                    "{sql}"
                );
                // No digit may follow `LIMIT `: that would be an interpolated
                // value rather than the bound parameter.
                let after_limit =
                    sql.rsplit("LIMIT ").next().unwrap_or_default();
                assert!(after_limit.starts_with('$'), "unbound LIMIT in {sql}");
                // The bound values cover the WHERE clause plus the cap, and
                // `$n` placeholders are 1-based, so the count of bound
                // values equals the index of the last placeholder.
                assert_eq!(values.len(), resolved.next_placeholder());
            }
        }
    }

    #[test]
    fn top_ips_count_block_events_and_scope_access_metadata() {
        for scope in [resolved(None), resolved(Some(Uuid::new_v4()))] {
            let (threats, values) = top_ips_sql(&scope, true);
            let site = if scope.site_id.is_some() {
                " AND site_id = $3"
            } else {
                ""
            };
            let (traffic, _) = top_ips_sql(&scope, false);
            assert!(!traffic.contains("status_code"), "{traffic}");
            assert!(traffic.contains(&format!(
                "WHERE security_events.timestamp >= $1 AND security_events.timestamp < $2{site} AND action = 'block'"
            )), "{traffic}");
            assert!(
                traffic.contains("ORDER BY traffic.requests DESC"),
                "{traffic}"
            );
            assert!(!threats.contains("status_code"), "{threats}");
            assert!(threats.contains(&format!(
                "FROM security_events WHERE security_events.timestamp >= $1 AND security_events.timestamp < $2{site} AND action = 'block'"
            )), "{threats}");
            assert!(threats.contains(&format!(
                "FROM access_logs WHERE access_logs.timestamp >= $1 AND access_logs.timestamp < $2{site} AND access_logs.client_ip = blocked_ips.client_ip"
            )), "{threats}");
            assert!(threats.contains(
                "ORDER BY blocked_ips.blocked DESC, traffic.requests DESC, blocked_ips.client_ip ASC"
            ), "{threats}");
            assert_eq!(values.len(), scope.next_placeholder());
        }
    }

    /// The threat table labels each address with the network it belongs to.
    /// The projection must collapse "unresolved" (`0`), a legacy out-of-range
    /// value and a NULL to the same NULL, so the console renders the number it
    /// was given rather than a plausible-looking wrong network.
    #[test]
    fn top_ips_projects_only_a_valid_asn() {
        for blocked_only in [false, true] {
            let (sql, _) = top_ips_sql(&resolved(None), blocked_only);
            assert!(
                sql.contains(&format!(
                    "MAX(CASE WHEN asn > 0 AND asn <= {MAX_ASN} THEN asn END) AS asn"
                )),
                "{sql}"
            );
        }
    }

    /// `GET /analytics/top-asns`: the statement groups by ASN over the same
    /// window/site filter as every other endpoint, drops unresolved rows
    /// before grouping, and orders by request count with a deterministic
    /// tie-break.
    #[test]
    fn top_asns_groups_by_asn_and_excludes_unresolved_rows() {
        let (sql, values) = top_asns_sql(&resolved(None));
        assert!(sql.contains("AND asn IS NOT NULL"), "{sql}");
        assert!(sql.contains("AND asn > 0 AND asn <= 4294967295"), "{sql}");
        assert!(sql.contains("GROUP BY asn"), "{sql}");
        assert!(
            sql.ends_with("ORDER BY requests DESC, asn ASC LIMIT $3"),
            "{sql}"
        );
        assert_eq!(values.len(), 3);

        let scoped = resolved(Some(Uuid::new_v4()));
        let (sql, values) = top_asns_sql(&scoped);
        assert!(sql.contains("AND site_id = $3"), "{sql}");
        assert!(sql.ends_with("LIMIT $4"), "{sql}");
        assert_eq!(values.len(), 4);
    }

    /// The response rows: a known network carries its organization name, an
    /// unlisted one keeps its number inside `Unknown (AS…)`, and a value that
    /// cannot be an AS number is dropped rather than mislabelled.
    #[test]
    fn top_asn_rows_resolve_names_and_drop_impossible_numbers() {
        let rows = top_asn_rows([
            (13335, 1_520),
            (64_512, 12),
            (0, 5),
            (-7, 3),
            (i64::from(u32::MAX) + 1, 1),
        ]);
        assert_eq!(2, rows.len(), "{rows:?}");
        assert_eq!(13335, rows[0].asn);
        assert_eq!("Cloudflare, Inc.", rows[0].asn_name);
        assert_eq!(1_520, rows[0].requests);
        assert_eq!(64_512, rows[1].asn);
        assert_eq!("Unknown (AS64512)", rows[1].asn_name);
        assert_eq!(12, rows[1].requests);
    }

    /// Regression (R5): the validity filter belongs to the statement, so
    /// `LIMIT` counts valid networks. Filtering only in the mapper meant a
    /// window dominated by AS0 / out-of-range rows could answer fewer than
    /// `limit` rows — the filter now runs before the aggregate is ordered and
    /// capped, and the mapper accepts exactly the range the statement admits.
    #[test]
    fn top_asns_filters_invalid_rows_before_the_limit() {
        let (sql, values) = top_asns_sql(&resolved(None));

        // The predicate is inside the WHERE clause, i.e. it runs before
        // GROUP BY/ORDER BY/LIMIT rather than after the cap.
        let where_end = sql.find("GROUP BY").expect("statement groups");
        let limit = sql.find("LIMIT ").expect("statement caps");
        let range = sql
            .find("AND asn > 0 AND asn <= 4294967295")
            .expect("validity range is in the statement");
        assert!(range < where_end, "{sql}");
        assert!(where_end < limit, "{sql}");
        assert_eq!(values.len(), 3);

        // The mapper accepts every value the statement admits (so it can
        // never shrink a page) and still rejects everything the statement
        // excludes.
        for admitted in [1_i64, 13_335, MAX_ASN] {
            assert!(
                top_asn(admitted, 1).is_some(),
                "AS{admitted} is admitted by the statement and must map"
            );
        }
        for rejected in [0_i64, -1, MAX_ASN + 1] {
            assert!(
                top_asn(rejected, 1).is_none(),
                "{rejected} is excluded by the statement and must not map"
            );
        }

        // A page of only-invalid rows no longer exists: the same limit is
        // applied to the already-filtered aggregate.
        assert!(
            sql.ends_with("ORDER BY requests DESC, asn ASC LIMIT $3"),
            "{sql}"
        );
    }

    /// An empty window answers an empty list — not an error and not a
    /// placeholder row.
    #[test]
    fn top_asn_rows_is_empty_for_an_empty_window() {
        assert!(top_asn_rows([]).is_empty());
        assert!(top_asn_rows(Vec::<(i64, i64)>::new()).is_empty());
    }

    #[test]
    fn blocked_only_parsing_is_strict() {
        assert!(!parse_blocked_only(None).expect("absent means false"));
        for raw in ["true", "1", "YES", " True "] {
            assert!(
                parse_blocked_only(Some(raw.to_string())).expect(raw),
                "{raw}"
            );
        }
        for raw in ["false", "0", "no", "No"] {
            assert!(
                !parse_blocked_only(Some(raw.to_string())).expect(raw),
                "{raw}"
            );
        }
        for raw in ["", "maybe", "2", "true;"] {
            assert!(
                parse_blocked_only(Some(raw.to_string())).is_err(),
                "{raw} must be rejected"
            );
        }
    }

    /// The real extractor path: the query string is flattened into
    /// `TopIpsQuery`, where serde hands every value over as a string. Without
    /// `deserialize_i64` on `RangeQuery::limit` this would fail with
    /// "invalid type: string \"8\", expected i64".
    #[test]
    fn blocked_only_survives_query_string_flattening() {
        let uri: axum::http::Uri =
            "/api/v1/analytics/top-ips?limit=8&blocked_only=true&interval=day"
                .parse()
                .expect("valid uri");
        let Query(query) =
            Query::<TopIpsQuery>::try_from_uri(&uri).expect("query parses");
        assert_eq!(query.range.limit, 8);
        assert_eq!(query.range.interval, "day");
        assert_eq!(query.blocked_only.as_deref(), Some("true"));

        // The shared `RangeQuery` extractor keeps working as before.
        let uri: axum::http::Uri = "/api/v1/analytics/top-paths?limit=8"
            .parse()
            .expect("valid uri");
        let Query(query) =
            Query::<RangeQuery>::try_from_uri(&uri).expect("query parses");
        assert_eq!(query.limit, 8);
    }

    /// D19: the bound cap is clamped even if a caller hands `Resolved` an
    /// out-of-range `limit` directly, so an unbounded scan cannot be
    /// requested through this path.
    #[test]
    fn the_bound_limit_is_always_clamped() {
        let mut out_of_range = resolved(None);
        out_of_range.limit = i64::MAX;
        assert_eq!(out_of_range.bound_limit(), MAX_LIMIT as u64);

        let mut negative = resolved(None);
        negative.limit = -5;
        assert_eq!(negative.bound_limit(), 1);

        let mut zero = resolved(None);
        zero.limit = 0;
        assert_eq!(zero.bound_limit(), 1);

        let mut in_range = resolved(None);
        in_range.limit = 42;
        assert_eq!(in_range.bound_limit(), 42);
    }

    #[test]
    fn intervals_are_whitelisted() {
        assert!(INTERVALS.contains(&"hour"));
        assert!(INTERVALS.contains(&"week"));
        assert!(!INTERVALS.contains(&"1 hour; DROP TABLE users"));
        assert_eq!(default_interval(), "hour");
        assert_eq!(default_limit(), 10);
    }

    #[test]
    fn bucket_seconds_covers_every_interval() {
        for interval in INTERVALS {
            assert!(bucket_seconds(interval) > 0);
        }
        assert_eq!(bucket_seconds("minute"), 60);
        assert_eq!(bucket_seconds("week"), 604_800);
    }

    #[test]
    fn traffic_steps_are_whitelisted() {
        assert!(TRAFFIC_STEPS.contains(&5));
        assert!(TRAFFIC_STEPS.contains(&3_600));
        assert!(!TRAFFIC_STEPS.contains(&7));
        assert!(!TRAFFIC_STEPS.contains(&86_401));
        assert_eq!(default_traffic_step(), 5);
    }

    /// C1: the active-visitors window defaults to 5 minutes and is clamped
    /// onto `1..=60` before it can reach the SQL layer.
    #[test]
    fn active_minutes_are_clamped() {
        assert_eq!(5, clamp_active_minutes(None));
        assert_eq!(1, clamp_active_minutes(Some(0)));
        assert_eq!(60, clamp_active_minutes(Some(999)));
        assert_eq!(30, clamp_active_minutes(Some(30)));
    }

    /// C1: the window value is a bound parameter, never a literal in the SQL.
    #[test]
    fn active_visitors_binds_the_window_and_site() {
        let (open_sql, placeholder) = active_visitors_sql(false);
        assert!(open_sql.ends_with("::interval"));
        assert!(!open_sql.contains("site_id"));
        assert_eq!(placeholder, 1);
        assert!(open_sql.contains("$1::text || ' minutes'"));

        let (scoped_sql, placeholder) = active_visitors_sql(true);
        assert!(scoped_sql.contains("site_id = $1"));
        assert!(scoped_sql.contains("$2::text || ' minutes'"));
        assert_eq!(placeholder, 2);
    }

    /// C2: `range=7d` resolves to the same window shape as the equivalent
    /// explicit `from`/`to` pair (same span, same handling), and an unknown
    /// range is a 400 `invalid_range` response.
    #[test]
    fn range_seven_days_expands_like_explicit_from_to() {
        let to = Utc::now();
        let from = to - Duration::hours(7 * 24);
        let explicit = expand_range(RangeQuery {
            site_id: None,
            from: Some(from.to_rfc3339()),
            to: Some(to.to_rfc3339()),
            range: None,
            interval: default_interval(),
            limit: default_limit(),
        })
        .expect("explicit range is always accepted");
        let explicit = resolve_range(
            &RangeQuery {
                site_id: None,
                from: explicit.from,
                to: explicit.to,
                range: None,
                interval: default_interval(),
                limit: default_limit(),
            },
            None,
        )
        .expect("explicit from/to are valid");
        let named = expand_range(RangeQuery {
            site_id: None,
            from: None,
            to: None,
            range: Some("7d".to_string()),
            interval: default_interval(),
            limit: default_limit(),
        })
        .expect("7d is a valid named range");
        let named =
            resolve_range(&named, None).expect("7d expands to a valid window");
        assert_eq!(named.to - named.from, explicit.to - explicit.from);
        assert_eq!(named.to - named.from, Duration::hours(7 * 24));

        let rejected = expand_range(RangeQuery {
            site_id: None,
            from: None,
            to: None,
            range: Some("14d".to_string()),
            interval: default_interval(),
            limit: default_limit(),
        });
        assert!(rejected.is_err(), "unknown range must be a 400 response");
    }

    /// C2: every UA pattern falls into its contract bucket and the branch
    /// order is fixed mobile → ai_bots → other → desktop, so a desktop agent
    /// can never shadow a mobile one and the generic `bot` keyword can never
    /// swallow an AI crawler.
    #[test]
    fn client_type_case_classifies_in_contract_order() {
        let sql = client_type_case();
        assert!(sql.starts_with("CASE"));
        assert!(sql.ends_with("ELSE 'desktop' END"));

        let mobile = ["mobile", "android", "iphone", "ipad", "ipod"];
        let ai_bots = ["gpt", "claude", "-ai", "extended", "perplexity"];
        let other = [
            "bot",
            "spider",
            "crawler",
            "curl",
            "wget",
            "python",
            "go-http-client",
            "headless",
        ];
        for pattern in mobile {
            let clause = sql
                .split("WHEN")
                .find(|clause| clause.contains(pattern))
                .unwrap_or_else(|| panic!("missing pattern {pattern}"));
            assert!(
                clause.contains("THEN 'mobile'"),
                "{pattern} must classify as mobile: {clause}"
            );
        }
        for pattern in ai_bots {
            let clause = sql
                .split("WHEN")
                .find(|clause| clause.contains(&format!("%{pattern}%")))
                .unwrap_or_else(|| panic!("missing pattern {pattern}"));
            assert!(
                clause.contains("THEN 'ai_bots'"),
                "{pattern} must classify as ai_bots: {clause}"
            );
        }
        for pattern in other {
            let clause = sql
                .split("WHEN")
                .find(|clause| clause.contains(&format!("%{pattern}%")))
                .unwrap_or_else(|| panic!("missing pattern {pattern}"));
            assert!(
                clause.contains("THEN 'other'"),
                "{pattern} must classify as other: {clause}"
            );
        }
        // The AI branch must precede `other`'s generic `bot` keyword, or
        // every `*bot` crawler would land in "other".
        assert!(
            sql.find("%bot%") > sql.find("%gpt%"),
            "ai_bots branches must come before the generic bot keyword"
        );
        // NULL / empty user agents are "other", before any ILIKE branch.
        assert!(
            sql.contains("user_agent IS NULL OR user_agent = '' THEN 'other'")
        );
        // No user input can reach this SQL: only the constant patterns above.
        for pattern in mobile.iter().chain(ai_bots.iter()).chain(other.iter()) {
            assert!(sql.contains(&format!("ILIKE '%{pattern}%'")));
        }
        assert_eq!(
            sql.matches("THEN").count(),
            mobile.len() + ai_bots.len() + other.len() + 1
        );
    }

    /// The AI pattern set deliberately covers only the distinctive markers;
    /// these catalogue families classify elsewhere, and the test pins the
    /// gap so a future expansion of `AI_BOTS` patterns is a conscious one.
    #[test]
    fn client_type_ai_gaps_land_in_their_contract_buckets() {
        // Families without a distinctive marker are caught by `other`'s
        // generic `bot` keyword.
        for ua in [
            "CCBot/2.0",
            "Bytespider",
            "Amazonbot/1.0",
            "YouBot/1.0",
            "Timpibot/0.1",
            "ImagesiftBot/1.0",
        ] {
            assert!(!client_type_case_matches(ua, "ai_bots"), "{ua}");
        }
        // Known gaps: the Meta families carry no marker; they fall to
        // desktop through the ELSE branch.
        for ua in ["meta-externalagent/1.1", "facebookexternalhit/1.1"] {
            assert!(!client_type_case_matches(ua, "ai_bots"), "{ua}");
            assert!(!client_type_case_matches(ua, "other"), "{ua}");
        }
        // The distinctive markers classify their families as AI bots.
        for ua in [
            "GPTBot/1.2",
            "ChatGPT-User/1.0",
            "ClaudeBot/1.0",
            "anthropic-ai/1.0",
            "Google-Extended/1.0",
            "PerplexityBot/1.0",
        ] {
            assert!(client_type_case_matches(ua, "ai_bots"), "{ua}");
        }
    }

    /// Evaluates the constant classifier against a sample user agent by
    /// mapping it onto the ILIKE branches the SQL CASE would take.
    fn client_type_case_matches(ua: &str, kind: &str) -> bool {
        fn ilike(ua: &str, pattern: &str) -> bool {
            ua.to_lowercase().contains(pattern)
        }
        if ua.is_empty() {
            return kind == "other";
        }
        match kind {
            "mobile" => {
                ilike(ua, "mobile")
                    || ilike(ua, "android")
                    || ilike(ua, "iphone")
                    || ilike(ua, "ipad")
                    || ilike(ua, "ipod")
            },
            "ai_bots" => {
                ilike(ua, "gpt")
                    || ilike(ua, "claude")
                    || ilike(ua, "-ai")
                    || ilike(ua, "extended")
                    || ilike(ua, "perplexity")
            },
            "other" => {
                ilike(ua, "bot")
                    || ilike(ua, "spider")
                    || ilike(ua, "crawler")
                    || ilike(ua, "curl")
                    || ilike(ua, "wget")
                    || ilike(ua, "python")
                    || ilike(ua, "go-http-client")
                    || ilike(ua, "headless")
            },
            _ => true,
        }
    }

    /// C2: shares are count/total and an empty window yields 0.0 everywhere.
    #[test]
    fn client_type_shares_are_zero_without_traffic() {
        let empty = ClientTypes {
            desktop: 0,
            mobile: 0,
            ai_bots: 0,
            other: 0,
            total: 0,
            desktop_share: share(0, 0),
            mobile_share: share(0, 0),
            ai_bots_share: share(0, 0),
            other_share: share(0, 0),
        };
        assert_eq!(empty.desktop_share, 0.0);
        assert_eq!(empty.mobile_share, 0.0);
        assert_eq!(empty.ai_bots_share, 0.0);
        assert_eq!(empty.other_share, 0.0);

        assert_eq!(share(25, 100), 0.25);
        assert_eq!(share(1, 3), 1.0 / 3.0);
    }
}
