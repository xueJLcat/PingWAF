//! Configuration backup targets, encrypted backup generation and downloads.

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{header, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use sea_orm::TransactionTrait;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::config_backup::{self, BackupView, TargetView};
use crate::config_backup_crypto::{decrypt_backup, BackupError};
use crate::config_catalog::VersionScope;
use crate::config_history;
use crate::config_restore::{self, RestoreOptions};
use crate::grpc::{notify_all_config_changed, notify_config_changed};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/config-backup-targets",
            get(list_targets).post(create_target),
        )
        .route(
            "/config-backup-targets/{target_id}",
            put(update_target).delete(delete_target),
        )
        .route("/config-backup-targets/{target_id}/test", post(test_target))
        .route("/config-backups", get(list_backups).post(create_backup))
        .route(
            "/config-backups/upload",
            post(upload_backup_file)
                .layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route("/config-backups/{backup_id}", get(show_backup))
        .route("/config-backups/{backup_id}/download", get(download_backup))
        .route("/config-backups/{backup_id}/upload", post(upload_backup))
        .route("/config-backups/{backup_id}/preview", post(preview_restore))
        .route("/config-backups/{backup_id}/restore", post(restore_backup))
}

fn backup_error(error: BackupError) -> ApiError {
    match error {
        BackupError::Database(error) => ApiError::from(error),
        other => ApiError::BadRequest(other.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct TargetCreateRequest {
    kind: String,
    name: String,
    config: Value,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Debug, Deserialize, Default)]
struct TargetUpdateRequest {
    name: Option<String>,
    config: Option<Value>,
    enabled: Option<bool>,
}

fn default_true() -> bool {
    true
}

async fn list_targets(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<Vec<TargetView>>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    Ok(Json(config_backup::list_targets(&state.db).await?))
}

async fn create_target(
    State(state): State<AppState>,
    current: AuthUser,
    Json(payload): Json<TargetCreateRequest>,
) -> Result<Json<TargetView>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let view = config_backup::create_target(
        &state.db,
        &payload.kind,
        &payload.name,
        payload.config,
        payload.enabled,
    )
    .await
    .map_err(backup_error)?;
    Ok(Json(view))
}

async fn update_target(
    State(state): State<AppState>,
    current: AuthUser,
    Path(target_id): Path<Uuid>,
    Json(payload): Json<TargetUpdateRequest>,
) -> Result<Json<TargetView>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let view = config_backup::update_target(
        &state.db,
        target_id,
        payload.name,
        payload.config,
        payload.enabled,
    )
    .await
    .map_err(backup_error)?;
    Ok(Json(view))
}

async fn delete_target(
    State(state): State<AppState>,
    current: AuthUser,
    Path(target_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    config_backup::delete_target(&state.db, target_id).await?;
    Ok(Json(json!({"deleted": true})))
}

async fn test_target(
    State(state): State<AppState>,
    current: AuthUser,
    Path(target_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    config_backup::test_backup_target(&state.db, target_id)
        .await
        .map_err(backup_error)?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
struct CreateBackupRequest {
    #[serde(default = "deployment_scope")]
    scope: String,
    site_id: Option<Uuid>,
    password: String,
    target_id: Option<Uuid>,
}

fn deployment_scope() -> String {
    "deployment".to_string()
}

fn parse_scope(
    scope: &str,
    site_id: Option<Uuid>,
) -> Result<VersionScope, ApiError> {
    match scope {
        "deployment" => Ok(VersionScope::Deployment),
        "global" => Ok(VersionScope::Global),
        "site" => site_id.map(VersionScope::Site).ok_or_else(|| {
            ApiError::BadRequest("site scope requires site_id".into())
        }),
        _ => Err(ApiError::BadRequest(
            "scope must be site, global or deployment".into(),
        )),
    }
}

async fn list_backups(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<Vec<BackupView>>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    Ok(Json(config_backup::list_backups(&state.db).await?))
}

async fn create_backup(
    State(state): State<AppState>,
    current: AuthUser,
    Json(payload): Json<CreateBackupRequest>,
) -> Result<Json<BackupView>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let scope = parse_scope(&payload.scope, payload.site_id)?;
    let backup = config_backup::create_backup_record(
        &state.db,
        scope,
        &payload.password,
        Some(&current.email),
        payload.target_id,
    )
    .await
    .map_err(backup_error)?;
    Ok(Json(backup))
}

async fn show_backup(
    State(state): State<AppState>,
    current: AuthUser,
    Path(backup_id): Path<Uuid>,
) -> Result<Json<BackupView>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    Ok(Json(
        config_backup::load_backup_view(&state.db, backup_id)
            .await
            .map_err(backup_error)?,
    ))
}

async fn download_backup(
    State(state): State<AppState>,
    current: AuthUser,
    Path(backup_id): Path<Uuid>,
) -> Result<Response<Body>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let backup = config_backup::load_backup(&state.db, backup_id)
        .await
        .map_err(backup_error)?;
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", backup.file_name),
        )
        .header("x-content-type-options", "nosniff")
        .body(Body::from(backup.payload))
        .map_err(|error| ApiError::Internal(error.to_string()))
}

#[derive(Debug, Deserialize)]
struct UploadRequest {
    target_id: Uuid,
}

async fn upload_backup(
    State(state): State<AppState>,
    current: AuthUser,
    Path(backup_id): Path<Uuid>,
    Json(payload): Json<UploadRequest>,
) -> Result<Json<Value>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    config_backup::enqueue_upload(&state.db, backup_id, payload.target_id)
        .await
        .map_err(backup_error)?;
    Ok(Json(json!({"status": "uploading"})))
}

fn restore_options(current: &AuthUser, scope: VersionScope, backup_id: Uuid) -> RestoreOptions {
    RestoreOptions {
        default_owner_id: Some(current.id),
        prune_sites: scope == VersionScope::Deployment,
        preserve_site_owners: false,
        source_backup_id: Some(backup_id),
    }
}

async fn prepare_preview(
    state: &AppState,
    current: &AuthUser,
    scope: VersionScope,
    snapshot: &Value,
    backup_id: Uuid,
) -> Result<config_restore::RestorePlan, ApiError> {
    let preview_tx = state
        .db
        .begin_with_config(
            Some(sea_orm::IsolationLevel::RepeatableRead),
            Some(sea_orm::AccessMode::ReadOnly),
        )
        .await?;
    let plan = config_restore::prepare_restore_with_agents(
        &preview_tx,
        &state.agents,
        scope,
        snapshot,
        restore_options(current, scope, backup_id),
    )
    .await?;
    preview_tx.commit().await?;
    Ok(plan)
}

fn preview_token(plan: &config_restore::RestorePlan, backup_id: Uuid, actor_id: Uuid) -> String {
    let mut hash = Sha256::new();
    hash.update(backup_id.as_bytes());
    hash.update(actor_id.as_bytes());
    hash.update(plan.state_digest.as_bytes());
    hex::encode(hash.finalize())
}

fn confirmed_preview(plan: &config_restore::RestorePlan, backup_id: Uuid, actor_id: Uuid) -> Value {
    let mut view = config_restore::preview(plan);
    view["preview_token"] = json!(preview_token(plan, backup_id, actor_id));
    view
}

async fn upload_backup_file(
    State(state): State<AppState>,
    current: AuthUser,
    mut multipart: Multipart,
) -> Result<Json<Value>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let mut file_name = "uploaded-backup.pwb.json".to_string();
    let mut payload = None;
    let mut password = None;
    let mut scope = "deployment".to_string();
    let mut site_id = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|error| ApiError::BadRequest(error.to_string()))?
    {
        match field.name() {
            Some("file") => {
                file_name =
                    field.file_name().map(str::to_string).unwrap_or(file_name);
                payload = Some(
                    field
                        .bytes()
                        .await
                        .map_err(|error| {
                            ApiError::BadRequest(error.to_string())
                        })?
                        .to_vec(),
                );
            },
            Some("password") => {
                password = Some(field.text().await.map_err(|error| {
                    ApiError::BadRequest(error.to_string())
                })?);
            },
            Some("scope") => {
                scope = field
                    .text()
                    .await
                    .map_err(|error| ApiError::BadRequest(error.to_string()))?;
            },
            Some("site_id") => {
                let raw = field
                    .text()
                    .await
                    .map_err(|error| ApiError::BadRequest(error.to_string()))?;
                site_id = Some(Uuid::parse_str(raw.trim()).map_err(|_| {
                    ApiError::BadRequest("site_id must be a UUID".into())
                })?);
            },
            _ => {},
        }
    }
    let payload = payload.ok_or_else(|| {
        ApiError::BadRequest("multipart field 'file' is required".into())
    })?;
    let password = password.ok_or_else(|| {
        ApiError::BadRequest("multipart field 'password' is required".into())
    })?;
    let scope = parse_scope(&scope, site_id)?;
    let (snapshot, manifest) = decrypt_backup(&payload, &password, scope)
        .await
        .map_err(backup_error)?;
    let txn = state.db.begin_with_config(
        Some(sea_orm::IsolationLevel::RepeatableRead), None,
    ).await?;
    let backup = config_backup::create_uploaded_backup_record(
        &txn,
        &file_name,
        manifest,
        payload,
        Some(&current.email),
    )
    .await
    .map_err(backup_error)?;
    let plan = config_restore::prepare_restore_with_agents(
        &txn, &state.agents, scope, &snapshot, restore_options(&current, scope, backup.id),
    ).await?;
    txn.commit().await?;
    Ok(Json(json!({
        "backup": backup,
        "preview": confirmed_preview(&plan, backup.id, current.id),
    })))
}

#[derive(Debug, Deserialize)]
struct RestorePasswordRequest {
    password: String,
}

#[derive(Debug, Deserialize)]
struct ConfirmRestoreRequest {
    password: String,
    preview_token: Option<String>,
}

async fn preview_restore(
    State(state): State<AppState>,
    current: AuthUser,
    Path(backup_id): Path<Uuid>,
    Json(payload): Json<RestorePasswordRequest>,
) -> Result<Json<Value>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let backup = config_backup::load_backup(&state.db, backup_id)
        .await
        .map_err(backup_error)?;
    let scope = parse_scope(&backup.scope, backup.site_id)?;
    let (snapshot, _) =
        decrypt_backup(&backup.payload, &payload.password, scope)
            .await
            .map_err(backup_error)?;
    let plan = prepare_preview(&state, &current, scope, &snapshot, backup_id).await?;
    Ok(Json(confirmed_preview(&plan, backup_id, current.id)))
}

async fn restore_backup(
    State(state): State<AppState>,
    current: AuthUser,
    Path(backup_id): Path<Uuid>,
    Json(payload): Json<ConfirmRestoreRequest>,
) -> Result<Json<Value>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let confirmation = payload.preview_token.as_deref().ok_or_else(|| {
        ApiError::Conflict("Preview the backup and confirm the current changes before restoring".into())
    })?;
    let backup = config_backup::load_backup(&state.db, backup_id)
        .await
        .map_err(backup_error)?;
    let scope = parse_scope(&backup.scope, backup.site_id)?;
    let (snapshot, _) =
        decrypt_backup(&backup.payload, &payload.password, scope)
            .await
            .map_err(backup_error)?;

    // Capture and restore in one serializable transaction. A concurrent edit
    // causes a serialization failure and a clean rollback instead of silently
    // disappearing from the pre-restore backup.
    let txn = state
        .db
        .begin_with_config(Some(sea_orm::IsolationLevel::Serializable), None)
        .await?;
    if scope.column_value().is_none() {
        config_history::lock_global_changes(&txn).await?;
    }
    let plan = config_restore::prepare_restore_with_agents(
        &txn,
        &state.agents,
        scope,
        &snapshot,
        restore_options(&current, scope, backup_id),
    )
    .await?;
    if preview_token(&plan, backup_id, current.id) != confirmation {
        return Err(ApiError::Conflict("Configuration changed since preview. Review the current changes and confirm again".into()));
    }
    let restored_sites = config_history::lock_restore_sites(&txn, &plan).await?;
    let pre_restore = config_backup::create_pre_restore_record_in_transaction(
        &txn,
        scope,
        &payload.password,
        Some(&format!("pre-restore:{backup_id}")),
        &plan.prune_site_ids,
    )
    .await
    .map_err(backup_error)?;
    let restore = config_restore::apply_restore(&txn, plan).await?;
    if scope == VersionScope::Deployment {
        config_history::record_global_change(&txn, "restore", Some(&current.email)).await?;
        config_history::record_restored_sites(&txn, &restored_sites, "restore", Some(&current.email)).await?;
    } else if let VersionScope::Site(id) = scope {
        crate::api::sites::touch_site_in(&txn, id).await?;
    }
    let new_version = config_history::record_version_in(&txn, scope, "restore", Some(&current.email), "").await?;
    txn.commit()
        .await
        .map_err(crate::api::sites::map_site_domain_conflict)?;

    let mut post_warnings = Vec::new();
    match scope {
        VersionScope::Site(site_id) => {
            for id in std::iter::once(site_id).chain(restore.shared_certificate_sites) {
                notify_config_changed(&state, id, Some(&current.email)).await;
            }
        },
        VersionScope::Global | VersionScope::Deployment => {
            notify_all_config_changed(&state, Some(&current.email)).await;
        },
    }
    if let Some(manager) = crate::notify::global() {
        manager.reload().await;
    }
    match crate::api::self_protection::refresh(&state.db).await {
        Ok(policy) => state.protection.store(policy),
        Err(error) => {
            post_warnings
                .push(format!("API protection refresh failed: {error}"));
        },
    }
    if scope == VersionScope::Deployment {
        if let Err(error) =
            crate::api::system_tls::load_active_certificate(&state).await
        {
            tracing::warn!(error = %error, "restored configuration but TLS reload failed");
            post_warnings.push(format!("TLS reload failed: {error}"));
        }
    }
    Ok(Json(json!({
        "restored": true,
        "pre_restore_backup_id": pre_restore.id,
        "new_version": new_version,
        "warnings": post_warnings,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::server_header_settings;
    use crate::config_catalog;
    use sea_orm::{ConnectionTrait, Database};
    use sea_orm_migration::MigratorTrait;

    #[tokio::test]
    #[ignore = "requires an empty disposable PostgreSQL database"]
    async fn approved_pages_round_trip_with_legacy_and_scoped_restore_postgres() {
        let db = Database::connect(std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap()).await.unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let owner = Uuid::new_v4();
        let site = Uuid::new_v4();
        let other = Uuid::new_v4();
        let rule = Uuid::new_v4();
        let neighbor = Uuid::new_v4();
        let digest = pingwaf_content::protection::body_digest(b"ok");
        db.execute_unprepared(&format!("
            INSERT INTO users(id,email,password_hash,created_at,updated_at) VALUES ('{owner}','page@test.invalid','unused',now(),now());
            INSERT INTO sites(id,user_id,name,domain,created_at,updated_at) VALUES
                ('{site}','{owner}','A','a.example.test',now(),now()),('{other}','{owner}','B','b.example.test',now(),now());
            INSERT INTO page_integrity_rules(id,site_id,path,candidate_body,candidate_digest,candidate_type)
                VALUES ('{rule}','{site}','/a',decode('6f6b','hex'),'{digest}','text/plain'),('{neighbor}','{other}','/b',NULL,NULL,NULL);
            INSERT INTO page_integrity_versions(rule_id,version,digest,body,content_type,approved_by)
                VALUES ('{rule}',1,'{digest}',decode('6f6b','hex'),'text/plain','{owner}'),
                       ('{neighbor}',1,'{digest}',decode('6f6b','hex'),'text/plain','{owner}');
            UPDATE page_integrity_rules SET mode='trusted_copy',active_version=1;
            INSERT INTO page_integrity_events(rule_id,category,detail) VALUES ('{rule}','changed','seen');"
        )).await.unwrap();
        let scope = VersionScope::Site(site);
        let snap = config_catalog::capture(&db, scope, true).await.unwrap();
        let rules = &snap["tables"]["page_integrity_rules"];
        assert_eq!(rules.as_array().unwrap().len(), 1);
        assert!(rules[0].get("candidate_body").is_none());
        let versions = &snap["tables"]["page_integrity_versions"];
        assert_eq!(versions.as_array().unwrap().len(), 1);
        assert_eq!(versions[0]["body"], "\\x6f6b");

        let mut bad = snap.clone();
        bad["tables"]["page_integrity_versions"][0]["body"] = json!("\\x7878");
        assert!(config_restore::prepare_restore(&db, scope, &bad, Default::default()).await.is_err());
        bad["tables"]["page_integrity_versions"][0] = versions[0].clone();
        bad["tables"]["page_integrity_versions"][0]["rule_id"] = json!(neighbor);
        assert!(config_restore::prepare_restore(&db, scope, &bad, Default::default()).await.is_err());
        let mut legacy = snap.clone();
        legacy["schema"] = json!(5);
        for name in ["page_integrity_rules", "page_integrity_versions"] {
            legacy["tables"].as_object_mut().unwrap().remove(name);
        }
        db.execute_unprepared(&format!("UPDATE page_integrity_rules SET mode='alert' WHERE id='{rule}'")).await.unwrap();
        for snapshot in [&legacy, &snap] {
            let tx = db.begin().await.unwrap();
            let plan = config_restore::prepare_restore(&tx, scope, snapshot, Default::default()).await.unwrap();
            if snapshot == &legacy { assert!(plan.warnings.iter().any(|w| w.contains("predates page integrity"))); }
            config_restore::apply_restore(&tx, plan).await.unwrap();
            tx.commit().await.unwrap();
            let mode = if snapshot == &legacy { "alert" } else { "trusted_copy" };
            let row = db.query_one_raw(sea_orm::Statement::from_string(db.get_database_backend(), format!(
                "SELECT mode, active_version, candidate_body, (SELECT count(*) FROM page_integrity_events WHERE rule_id='{rule}') AS events,
                 (SELECT count(*) FROM page_integrity_versions WHERE rule_id='{neighbor}') AS other_versions
                 FROM page_integrity_rules WHERE id='{rule}'"))).await.unwrap().unwrap();
            assert_eq!(row.try_get::<String>("", "mode").unwrap(), mode);
            assert_eq!(row.try_get::<i64>("", "active_version").unwrap(), 1);
            assert_eq!(row.try_get::<Vec<u8>>("", "candidate_body").unwrap(), b"ok");
            assert_eq!(row.try_get::<i64>("", "events").unwrap(), 1);
            assert_eq!(row.try_get::<i64>("", "other_versions").unwrap(), 1);
        }
        db.execute_unprepared(&format!("DELETE FROM sites WHERE id='{site}'")).await.unwrap();
        let tx = db.begin().await.unwrap();
        let plan = config_restore::prepare_restore(&tx, scope, &snap, Default::default()).await.unwrap();
        config_restore::apply_restore(&tx, plan).await.unwrap();
        tx.commit().await.unwrap();
        let restored = config_catalog::capture(&db, scope, true).await.unwrap();
        assert_eq!(restored["tables"]["page_integrity_rules"], *rules);
        assert_eq!(restored["tables"]["page_integrity_versions"], *versions);
    }

    #[tokio::test]
    #[ignore = "requires an empty disposable PostgreSQL database"]
    async fn restore_confirmation_and_legacy_header_postgres() {
        let db = Database::connect(std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap()).await.unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let state = State(AppState::new(db.clone(), Default::default(), crate::grpc::AgentRegistry::new()));
        let admin = AuthUser::new(Uuid::new_v4(), "admin@example.test", "admin");
        let password = Uuid::new_v4().to_string();
        db.execute_unprepared(r#"INSERT INTO instance_settings(key,value,updated_at)
            VALUES ('response.server_header','{"mode":"custom","value":"Original"}',now())"#).await.unwrap();
        let mut legacy = config_catalog::capture(&db, VersionScope::Deployment, true).await.unwrap();
        legacy["schema"] = json!(4);
        let legacy_tables = legacy["tables"].as_object_mut().unwrap();
        legacy_tables.remove("tls_settings");
        legacy_tables.remove("page_integrity_rules");
        legacy_tables.remove("page_integrity_versions");
        legacy["tables"]["instance_settings"].as_array_mut().unwrap()
            .retain(|row| row["key"] != server_header_settings::SETTINGS_KEY);
        let backup = config_backup::create_backup_record(&db, VersionScope::Deployment, &password, None, None)
            .await.unwrap();
        let preview = || preview_restore(state.clone(), admin.clone(), Path(backup.id),
            Json(RestorePasswordRequest { password: password.clone() }));
        let restore = |token: Option<String>| restore_backup(state.clone(), admin.clone(), Path(backup.id),
            Json(ConfirmRestoreRequest { password: password.clone(), preview_token: token }));
        let first = preview().await.unwrap().0;
        db.execute_unprepared(r#"UPDATE instance_settings SET value='{"mode":"hidden","value":""}'
            WHERE key='response.server_header'"#).await.unwrap();
        assert!(matches!(restore(None).await, Err(ApiError::Conflict(_))));
        assert!(matches!(restore(first["preview_token"].as_str().map(str::to_owned)).await, Err(ApiError::Conflict(_))));
        assert_eq!(config_backup::list_backups(&db).await.unwrap().len(), 1);
        assert_eq!(server_header_settings::load(&db).await.unwrap().mode, "hidden");
        let second = preview().await.unwrap().0;
        assert_ne!(first["preview_token"], second["preview_token"]);
        db.execute_unprepared("UPDATE instance_settings SET updated_at=now() WHERE key='response.server_header'")
            .await.unwrap();
        let result = restore(second["preview_token"].as_str().map(str::to_owned)).await.unwrap();
        assert_eq!(result.0["restored"], true);
        assert_eq!(server_header_settings::load(&db).await.unwrap().value, "Original");

        let tx = db.begin().await.unwrap();
        let plan = config_restore::prepare_restore(&tx, VersionScope::Deployment, &legacy,
            RestoreOptions::default()).await.unwrap();
        config_restore::apply_restore(&tx, plan).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(server_header_settings::load(&db).await.unwrap().value, "Original");
    }
}
