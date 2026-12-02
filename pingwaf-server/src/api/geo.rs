//! Geo restriction management: per-site geographic blocking/allowing.

use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::Json;
use axum::Router;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::capabilities;
use crate::api::common::{
    load_site_read, load_site_write, parse_uuid, query_all,
};
use crate::api::error::ApiError;
use crate::api::sites::finish_site_change;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::models::{action, geo_rules, site};

/// Valid geo modes.
mod geo_mode {
    pub const BLOCK_LIST: &str = "block_list";
    pub const ALLOW_LIST: &str = "allow_list";

    pub fn is_valid(mode: &str) -> bool {
        matches!(mode, BLOCK_LIST | ALLOW_LIST)
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateGeoRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub countries: Option<Vec<String>>,
    #[serde(default)]
    pub blocked_asns: Option<Vec<String>>,
    #[serde(default)]
    pub block_unknown: Option<bool>,
    #[serde(default)]
    pub action: Option<String>,
    /// Empty = the whole site.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub match_type: Option<String>,
}

/// How far back the country statistics look.
const STATS_WINDOW_HOURS: i64 = 24;
/// Countries returned by the statistics endpoint.
const STATS_LIMIT: i64 = 20;

/// One country's request count over the trailing window.
#[derive(Debug, Serialize)]
pub struct CountryStat {
    pub country_code: String,
    pub requests: i64,
    /// Requests the WAF refused in the same window (HTTP 403/429, the same
    /// definition `analytics::top-ips` uses). Drives the globe's threat layer,
    /// so the map can show where attacks come from next to where traffic does.
    pub blocked: i64,
}

/// WAF refusal, matching `analytics::BLOCKED_REQUESTS_FILTER` — one definition
/// per surface so "blocked" cannot mean 403-only on one page and 403+429 on
/// another.
const BLOCKED_SQL: &str =
    "COUNT(*) FILTER (WHERE status_code = 403 OR status_code = 429)";

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/sites/{site_id}/geo", get(get_geo).put(update_geo))
        .route("/sites/{site_id}/geo/stats", get(geo_stats))
        .route("/geo/global-stats", get(geo_global_stats))
}

/// Query parameters for the cross-site country statistics.
#[derive(Debug, Deserialize)]
pub struct GeoStatsQuery {
    /// Look-back window in hours (default 24, capped at 31 days).
    pub hours: Option<i64>,
    /// Maximum number of countries returned (the world map wants far more
    /// granularity than the per-site top-20 bar chart).
    pub limit: Option<i64>,
}

/// `GET /api/v1/sites/{site_id}/geo/stats`
///
/// Requests per country over the last 24 hours, for the bar chart next to the
/// policy editor. Traffic whose country could not be resolved is skipped.
async fn geo_stats(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<CountryStat>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;

    let since =
        chrono::Utc::now() - chrono::Duration::hours(STATS_WINDOW_HOURS);
    let rows = query_all(
        &state.db,
        &format!(
            "SELECT country_code, COUNT(*) AS requests, {BLOCKED_SQL} AS blocked \
             FROM access_logs \
             WHERE site_id = $1 AND timestamp >= $2 \
               AND country_code IS NOT NULL AND country_code <> '' \
             GROUP BY country_code ORDER BY requests DESC LIMIT $3"
        ),
        vec![id.into(), since.into(), STATS_LIMIT.into()],
    )
    .await?;

    Ok(Json(
        rows.iter()
            .map(|row| CountryStat {
                country_code: row
                    .try_get::<String>("", "country_code")
                    .unwrap_or_default(),
                requests: row
                    .try_get::<i64>("", "requests")
                    .unwrap_or_default(),
                blocked: row.try_get::<i64>("", "blocked").unwrap_or_default(),
            })
            .collect(),
    ))
}

/// `GET /api/v1/geo/global-stats`
///
/// Requests per country over the trailing window, aggregated across every
/// site the caller may see (administrators: all sites; tenants: the sites
/// they own). Drives the world map on the global traffic page.
async fn geo_global_stats(
    State(state): State<AppState>,
    current: AuthUser,
    Query(params): Query<GeoStatsQuery>,
) -> Result<Json<Vec<CountryStat>>, ApiError> {
    const MAX_HOURS: i64 = 31 * 24;
    const MAX_COUNTRIES: i64 = 250;

    let hours = params
        .hours
        .unwrap_or(STATS_WINDOW_HOURS)
        .clamp(1, MAX_HOURS);
    let limit = params.limit.unwrap_or(100).clamp(1, MAX_COUNTRIES);
    let since = chrono::Utc::now() - chrono::Duration::hours(hours);

    // Same visibility rule the config-push path uses: administrators see
    // everything, tenants see the sites they own.
    let mut sql = format!(
        "SELECT country_code, COUNT(*) AS requests, {BLOCKED_SQL} AS blocked \
         FROM access_logs \
         WHERE timestamp >= $1 \
           AND country_code IS NOT NULL AND country_code <> ''"
    );
    let mut values: Vec<sea_orm::Value> = vec![since.into()];
    if !current.is_admin() {
        let owned: Vec<site::Model> = site::Entity::find()
            .filter(site::Column::UserId.eq(current.id))
            .all(&state.db)
            .await?;
        if owned.is_empty() {
            return Ok(Json(Vec::new()));
        }
        let placeholders: Vec<String> =
            (2..=owned.len() + 1).map(|n| format!("${n}")).collect();
        sql.push_str(&format!(" AND site_id IN ({})", placeholders.join(",")));
        for s in &owned {
            values.push(s.id.into());
        }
    }
    sql.push_str(&format!(
        " GROUP BY country_code ORDER BY requests DESC LIMIT ${}",
        values.len() + 1
    ));
    values.push(limit.into());

    let rows = query_all(&state.db, &sql, values).await?;

    Ok(Json(
        rows.iter()
            .map(|row| CountryStat {
                country_code: row
                    .try_get::<String>("", "country_code")
                    .unwrap_or_default(),
                requests: row
                    .try_get::<i64>("", "requests")
                    .unwrap_or_default(),
                blocked: row.try_get::<i64>("", "blocked").unwrap_or_default(),
            })
            .collect(),
    ))
}

/// `GET /api/v1/sites/{site_id}/geo`
async fn get_geo(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<geo_rules::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;

    let row = find_or_create(&state.db, id).await?;
    Ok(Json(row))
}

/// `PUT /api/v1/sites/{site_id}/geo`
async fn update_geo(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
    Json(payload): Json<UpdateGeoRequest>,
) -> Result<Json<geo_rules::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    let tx = crate::config_history::begin_site_change(&state.db, id).await?;
    load_site_write(&tx, id, &current).await?;

    let row = find_or_create(&tx, id).await?;
    let stored_path = row.path.clone();
    let stored_match_type = row.match_type.clone();
    let mut active: geo_rules::ActiveModel = row.into();

    if let Some(enabled) = payload.enabled {
        active.enabled = Set(enabled);
    }
    if let Some(mode) = payload.mode {
        if !geo_mode::is_valid(&mode) {
            return Err(ApiError::BadRequest(format!(
                "invalid geo mode '{mode}'; expected block_list or allow_list"
            )));
        }
        active.mode = Set(mode);
    }
    if let Some(countries) = payload.countries {
        let normalised: Vec<String> = countries
            .iter()
            .map(|c| c.trim().to_uppercase())
            .filter(|c| {
                c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic())
            })
            .collect();
        active.countries = Set(normalised);
    }
    if let Some(asns) = payload.blocked_asns {
        let normalised: Vec<String> = asns
            .iter()
            .map(|a| a.trim().to_uppercase())
            .filter(|a| !a.is_empty())
            .collect();
        active.blocked_asns = Set(normalised);
    }
    if let Some(block_unknown) = payload.block_unknown {
        active.block_unknown = Set(block_unknown);
    }
    if let Some(action_str) = payload.action {
        if !action::is_valid_geo(&action_str) {
            return Err(ApiError::BadRequest(format!(
                "invalid geo action '{action_str}'; expected block, challenge, js_challenge or basic_auth"
            )));
        }
        active.action = Set(action_str);
    }
    if payload.path.is_some() || payload.match_type.is_some() {
        let (path, match_type) =
            crate::api::path_exceptions::validate_optional_path(
                payload.path.as_deref().unwrap_or(&stored_path),
                // A partial update that only rewrites `path` must keep the
                // stored scope type: falling back to `None` here let
                // `validate_optional_path` default the pair to `prefix`, which
                // silently downgraded a regex scope (and skipped the
                // capability gate, which then saw `prefix`).
                Some(
                    payload
                        .match_type
                        .as_deref()
                        .unwrap_or(stored_match_type.as_str()),
                ),
            )?;
        // The gate sees the effective scope (after merging onto the stored
        // row), not the raw payload — a partial update that only sends `path`
        // inherits the stored `match_type`.
        capabilities::ensure_attached_scope_supported(
            &tx,
            id,
            Some(&path),
            &match_type,
        )
        .await?;
        active.path = Set(path);
        active.match_type = Set(match_type);
    }
    active.updated_at = Set(chrono::Utc::now());

    let updated = active.update(&tx).await?;
    tracing::info!(site_id = %id, "geo rules updated");
    finish_site_change(&state, tx, id, &current.email).await?;

    Ok(Json(updated))
}

/// Finds the geo_rules row for a site, creating a default one if absent.
async fn find_or_create(
    db: &impl sea_orm::ConnectionTrait,
    site_id: Uuid,
) -> Result<geo_rules::Model, ApiError> {
    if let Some(row) = geo_rules::Entity::find()
        .filter(geo_rules::Column::SiteId.eq(site_id))
        .one(db)
        .await?
    {
        return Ok(row);
    }

    let now = chrono::Utc::now();
    let model = geo_rules::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(site_id),
        enabled: Set(false),
        mode: Set(geo_mode::BLOCK_LIST.to_string()),
        countries: Set(Vec::new()),
        blocked_asns: Set(Vec::new()),
        block_unknown: Set(false),
        action: Set(action::BLOCK.to_string()),
        path: Set(String::new()),
        match_type: Set("prefix".to_string()),
        updated_at: Set(now),
    }
    .insert(db)
    .await?;

    Ok(model)
}

#[cfg(test)]
mod version_tests {
    use super::*;
    use crate::models::config_version;
    use sea_orm::{ConnectionTrait, DbBackend, QueryOrder, Statement};
    use sea_orm_migration::MigratorTrait;

    #[tokio::test]
    #[ignore = "requires a fresh disposable PostgreSQL database"]
    async fn site_history_tracks_concurrent_writers_postgres() {
        let db = sea_orm::Database::connect(
            std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap(),
        )
        .await
        .unwrap();
        let empty = db
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT to_regclass('sites') IS NULL",
            ))
            .await
            .unwrap()
            .unwrap();
        assert!(empty.try_get_by_index::<bool>(0).unwrap());
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let owner = Uuid::new_v4();
        let site = Uuid::new_v4();
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "INSERT INTO users(id,email,password_hash,created_at,updated_at) VALUES($1,'owner@example.test','unused',now(),now())",
            [owner.into()])).await.unwrap();
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "INSERT INTO sites(id,user_id,name,domain,created_at,updated_at) VALUES($1,$2,'test','history.example.test',now(),now())",
            [site.into(),owner.into()])).await.unwrap();
        let state = State(AppState::new(
            db.clone(),
            Default::default(),
            crate::grpc::AgentRegistry::new(),
        ));
        let codes = ["AT", "BE", "CH", "DE", "ES", "PT"];
        let mut actors = std::collections::HashMap::new();
        for code in codes.into_iter().chain(["FR"]) {
            let admin = AuthUser::new(
                Uuid::new_v4(),
                format!("{code}@example.test"),
                "admin",
            );
            db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
                "INSERT INTO users(id,email,password_hash,role,created_at,updated_at) VALUES($1,$2,'unused','admin',now(),now())",
                [admin.id.into(), admin.email.clone().into()])).await.unwrap();
            actors.insert(code, admin);
        }
        let save = |code: &str| {
            let body =
                serde_json::from_value(serde_json::json!({"countries":[code]}))
                    .unwrap();
            update_geo(
                state.clone(),
                actors[code].clone(),
                Path(site.to_string()),
                Json(body),
            )
        };
        let results =
            futures_util::future::join_all(codes.iter().map(|code| save(code)))
                .await;
        for (result, code) in results.into_iter().zip(codes) {
            assert_eq!(result.unwrap().0.countries, [code]);
        }
        let history = || {
            config_version::Entity::find()
                .filter(config_version::Column::SiteId.eq(site))
                .order_by_asc(config_version::Column::Id)
                .all(&db)
        };
        let versions = history().await.unwrap();
        assert_eq!(versions.len(), codes.len());
        for code in codes {
            let email = format!("{code}@example.test");
            let version = versions
                .iter()
                .find(|v| v.actor.as_deref() == Some(email.as_str()))
                .unwrap();
            assert_eq!(
                version.snapshot["tables"]["geo_rules"][0]["countries"],
                serde_json::json!([code])
            );
        }
        let last_code = versions.last().unwrap().snapshot["tables"]["geo_rules"][0]["countries"][0].as_str().unwrap();
        // Older digests can also be 64 characters. Missing catalog tables that
        // are still empty and a different digest scheme must not add a version.
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE config_versions SET config_hash=repeat('0',64), snapshot=jsonb_set(snapshot::jsonb,'{tables}',(snapshot::jsonb->'tables')-'page_integrity_rules'-'page_integrity_versions')::json WHERE id=$1",
            [versions.last().unwrap().id.into()])).await.unwrap();
        assert_eq!(save(last_code).await.unwrap().0.countries, [last_code]);
        assert_eq!(history().await.unwrap().len(), versions.len());

        db.execute_unprepared("ALTER TABLE config_versions ADD CONSTRAINT reject_test_actor CHECK (actor IS DISTINCT FROM 'FR@example.test')").await.unwrap();
        assert!(save("FR").await.is_err());
        let current = || {
            geo_rules::Entity::find()
                .filter(geo_rules::Column::SiteId.eq(site))
                .one(&db)
        };
        assert_eq!(current().await.unwrap().unwrap().countries, [last_code]);
        assert_eq!(history().await.unwrap().len(), versions.len());

        let target = &versions[0];
        let outcome = crate::config_history::rollback(
            &db,
            target.id,
            Some("rollback@example.test"),
        )
        .await
        .unwrap();
        let last = history().await.unwrap().pop().unwrap();
        assert_eq!(outcome.new_version, Some(last.id));
        assert_eq!(last.actor.as_deref(), Some("rollback@example.test"));
        assert_eq!(last.config_hash, target.config_hash);
        assert_eq!(
            serde_json::json!(current().await.unwrap().unwrap().countries),
            target.snapshot["tables"]["geo_rules"][0]["countries"]
        );
    }
}
