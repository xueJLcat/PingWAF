//! Configuration version history: list, inspect, delete and roll back.
//!
//! Versions are recorded by the configuration push path
//! ([`crate::grpc::notify_config_changed`]). Removing a history row does not
//! change the live configuration or notify the agents.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use sea_orm::{ColumnTrait, EntityTrait, FromQueryResult, JoinType, QueryFilter, QueryOrder, QuerySelect, Select};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::config_catalog::sanitize_snapshot_for_output;
use crate::config_history::{self, VersionScope};
use crate::grpc::{notify_all_config_changed, notify_config_changed};
use crate::models::{config_version, site};

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/config-versions", get(list_versions))
        .route("/config-versions/prune", post(prune_versions))
        .route(
            "/config-versions/{version_id}",
            get(show_version).delete(delete_version),
        )
        .route(
            "/config-versions/{version_id}/rollback",
            post(rollback_version),
        )
}

/// One row of the version list: everything except the snapshot payload.
#[derive(Debug, Serialize, FromQueryResult)]
pub struct VersionSummary {
    pub id: i64,
    pub scope: String,
    pub site_id: Option<Uuid>,
    /// The site's domain, resolved for display.
    pub site_domain: Option<String>,
    pub config_hash: String,
    pub source: String,
    pub actor: Option<String>,
    /// Per-table row counts captured with the version.
    pub summary: Option<Value>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ListVersionsQuery {
    /// `"global"` selects deployment-wide versions, a site UUID that site's.
    pub site_id: Option<String>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
    /// Continue after this version in descending ID order.
    pub before_id: Option<i64>,
}

/// The list never selects a snapshot, including when resolving the site label.
fn summary_query() -> Select<config_version::Entity> {
    use config_version::Column;
    config_version::Entity::find()
        .select_only()
        .columns([Column::Id, Column::Scope, Column::SiteId, Column::ConfigHash,
            Column::Source, Column::Actor, Column::Summary, Column::CreatedAt])
        .column_as(site::Column::Domain, "site_domain")
        .join(
            JoinType::LeftJoin,
            config_version::Entity::belongs_to(site::Entity)
                .from(Column::SiteId)
                .to(site::Column::Id)
                .into(),
        )
}

/// `GET /api/v1/config-versions` — administrators only.
async fn list_versions(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<ListVersionsQuery>,
) -> Result<Json<Vec<VersionSummary>>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;

    let ListVersionsQuery {
        site_id,
        limit,
        offset,
        before_id,
    } = query;
    let limit = limit.unwrap_or(50).clamp(1, 200);
    let offset = offset.unwrap_or(0);
    let mut query = summary_query()
        .order_by_desc(config_version::Column::Id)
        .limit(limit)
        .offset(offset);
    if let Some(id) = before_id {
        query = query.filter(config_version::Column::Id.lt(id));
    }
    query = match site_id.as_deref() {
        None => query,
        Some("global") => query
            .filter(config_version::Column::Scope.eq("global"))
            .filter(config_version::Column::SiteId.is_null()),
        Some("deployment") => query
            .filter(config_version::Column::Scope.eq("deployment"))
            .filter(config_version::Column::SiteId.is_null()),
        Some(raw) => {
            let site_id = Uuid::parse_str(raw.trim()).map_err(|_| {
                ApiError::BadRequest(
                    "site_id must be a UUID, 'global' or 'deployment'"
                        .to_string(),
                )
            })?;
            query
                .filter(config_version::Column::Scope.eq("site"))
                .filter(config_version::Column::SiteId.eq(site_id))
        },
    };

    let summaries = query.into_model::<VersionSummary>().all(&state.db).await?;
    Ok(Json(summaries))
}

/// `POST /api/v1/config-versions/prune` — immediately apply the retention
/// policy to every scope, including scopes with no recent writes.
async fn prune_versions(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<Value>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let deleted = config_history::prune_expired(&state.db).await?;
    let cutoff = Utc::now()
        - chrono::Duration::days(config_history::VERSION_RETENTION_DAYS);
    tracing::info!(deleted, actor = %current.email, "configuration versions pruned manually");
    Ok(Json(serde_json::json!({
        "deleted": deleted,
        "cutoff": cutoff,
    })))
}

/// `GET /api/v1/config-versions/{id}` — administrators only. Returns the
/// full snapshot; the console uses it for the JSON preview and the CLI for
/// offline inspection.
async fn show_version(
    State(state): State<AppState>,
    current: AuthUser,
    Path(version_id): Path<i64>,
) -> Result<Json<config_version::Model>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let mut row = config_version::Entity::find_by_id(version_id)
        .one(&state.db)
        .await?
        .ok_or(ApiError::NotFound(format!(
            "version {version_id} not found"
        )))?;
    // A historical snapshot may predate secret stripping. Do not expose it
    // merely because the version is old enough to contain the material.
    row.snapshot = sanitize_snapshot_for_output(&row.snapshot);
    Ok(Json(row))
}

/// Deletes a single historical snapshot, including its rollback payload.
async fn delete_version(
    State(state): State<AppState>,
    current: AuthUser,
    Path(version_id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let result = config_version::Entity::delete_by_id(version_id)
        .exec(&state.db)
        .await?;
    if result.rows_affected == 0 {
        return Err(ApiError::NotFound(format!(
            "version {version_id} not found"
        )));
    }
    tracing::info!(version_id, actor = %current.email, "configuration snapshot deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/config-versions/{id}/rollback` — administrators only.
///
/// Restores the snapshot inside a transaction, then pushes the restored
/// configuration to the agents like any other change. The rollback itself is
/// recorded as a new version attributed to the operator.
async fn rollback_version(
    State(state): State<AppState>,
    current: AuthUser,
    Path(version_id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;

    // A missing snapshot surfaces through `From<DbErr>`, which answers a 404
    // with the generic "not found" text: `RecordNotFound` carries the lookup
    // string, and echoing it named the table to the caller.
    let outcome = config_history::rollback_with_agents(
        &state.db,
        &state.agents,
        version_id,
        Some(&current.email),
    )
    .await
    .map_err(ApiError::from)?;

    match outcome.scope {
        VersionScope::Site(site_id) => {
            for id in std::iter::once(site_id).chain(outcome.shared_certificate_sites) {
                notify_config_changed(&state, id, Some(&current.email)).await;
            }
        },
        VersionScope::Global | VersionScope::Deployment => {
            // The restored settings ride in every bundle.
            notify_all_config_changed(&state, Some(&current.email)).await;
        },
    }

    tracing::info!(
        actor = %current.email,
        restored = outcome.restored_version,
        new_version = ?outcome.new_version,
        "configuration rolled back from the console"
    );

    Ok(Json(serde_json::json!({
        "restored_version": outcome.restored_version,
        "new_version": outcome.new_version,
        "scope": match outcome.scope {
            VersionScope::Site(site_id) => site_id.to_string(),
            VersionScope::Global => "global".to_string(),
            VersionScope::Deployment => "deployment".to_string(),
        },
    })))
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use sea_orm::DbErr;

    use super::*;

    #[test]
    fn summary_query_projects_only_version_metadata_and_domain() {
        use sea_orm::{DbBackend, QueryTrait};
        let sql = summary_query().build(DbBackend::Postgres).to_string();
        let columns = sql.split(" FROM ").next().unwrap();
        assert!(!columns.contains("snapshot"));
        assert!(!columns.contains('*'));
        assert!(columns.contains("\"sites\".\"domain\" AS \"site_domain\""));
        assert!(!columns.contains("\"sites\".\"site_handler\""));
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL"]
    async fn delete_snapshot_postgres() {
        use sea_orm::{ActiveModelTrait, Database, Set};
        use sea_orm_migration::MigratorTrait;

        let db = Database::connect(
            std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap(),
        )
        .await
        .unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let mut ids = Vec::new();
        for scope in ["global", "deployment"] {
            let row = config_version::ActiveModel {
                scope: Set(scope.into()),
                source: Set("api".into()),
                snapshot: Set(serde_json::json!({"schema": 2, "tables": {}})),
                created_at: Set(Utc::now()),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            ids.push(row.id);
        }
        let state = State(AppState::new(
            db,
            Default::default(),
            crate::grpc::AgentRegistry::new(),
        ));
        let admin = AuthUser::new(Uuid::new_v4(), "admin@example.test", "admin");
        let viewer = AuthUser::new(Uuid::new_v4(), "viewer@example.test", "viewer");
        let target = ids[0];
        let query = |before_id, site_id| Query(ListVersionsQuery {
            site_id, limit: Some(1), offset: None, before_id,
        });
        let first = list_versions(state.clone(), admin.clone(), query(None, None)).await.unwrap();
        assert_eq!(first.0[0].id, ids[1]);
        let older = list_versions(state.clone(), admin.clone(), query(Some(ids[1]), None)).await.unwrap();
        assert_eq!(older.0[0].id, target);
        let filtered = list_versions(state.clone(), admin.clone(),
            query(Some(ids[1]), Some("deployment".into()))).await.unwrap();
        assert!(filtered.0.is_empty());
        let denied = delete_version(state.clone(), viewer, Path(target))
            .await.unwrap_err();
        assert_eq!(denied.into_response().status(), StatusCode::FORBIDDEN);
        let removed = delete_version(state.clone(), admin.clone(), Path(target))
            .await.unwrap();
        assert_eq!(removed, StatusCode::NO_CONTENT);
        let repeated = delete_version(state.clone(), admin.clone(), Path(target))
            .await.unwrap_err();
        assert_eq!(repeated.into_response().status(), StatusCode::NOT_FOUND);
        assert!(show_version(state.clone(), admin.clone(), Path(ids[1])).await.is_ok());
        let missing = rollback_version(state, admin, Path(target)).await.unwrap_err();
        assert_eq!(missing.into_response().status(), StatusCode::NOT_FOUND);
    }

    /// R-04: a rollback target that no longer exists reaches the caller as the
    /// shared 404 envelope. `config_history::rollback` reports it as
    /// `DbErr::RecordNotFound("site not found")`, whose text named the table,
    /// so the handler must not build its own `ApiError::NotFound` around it.
    #[tokio::test]
    async fn a_missing_rollback_target_answers_the_generic_not_found() {
        let err = ApiError::from(DbErr::RecordNotFound(
            "sites: no row for id 7".to_string(),
        ));
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = to_bytes(response.into_body(), 8192).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "error": { "code": "not_found", "message": "not found" }
            })
        );
    }
}
