//! Backup records, target credentials and bounded remote upload tasks.

use std::sync::{Arc, LazyLock};

use chrono::Utc;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction,
    ColumnTrait, DbBackend, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set, Statement,
};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::config_backup_crypto::{
    create_encrypted_backup, create_encrypted_backup_with_connection,
    BackupError,
};
use crate::config_backup_targets::{test_target, upload_to_target};
use crate::config_catalog::VersionScope;
use crate::models::{config_backup, config_backup_target};
use crate::notify::secretbox;

static UPLOAD_PERMITS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(2)));

#[derive(Debug, Serialize)]
pub struct TargetView {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub config: Value,
    pub enabled: bool,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct BackupView {
    pub id: Uuid,
    pub scope: String,
    pub site_id: Option<Uuid>,
    pub target_id: Option<Uuid>,
    pub status: String,
    pub file_name: String,
    pub manifest: Value,
    pub checksum: String,
    pub error: String,
    pub actor: Option<String>,
    pub size_bytes: usize,
    pub created_at: chrono::DateTime<Utc>,
    pub completed_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Debug, sea_orm::FromQueryResult)]
struct BackupMetadata {
    id: Uuid,
    scope: String,
    site_id: Option<Uuid>,
    target_id: Option<Uuid>,
    status: String,
    file_name: String,
    manifest: Value,
    checksum: String,
    error: String,
    actor: Option<String>,
    size_bytes: i32,
    created_at: chrono::DateTime<Utc>,
    completed_at: Option<chrono::DateTime<Utc>>,
}

fn secret_fields(config: &Value) -> bool {
    ["secret_access_key", "token"].iter().any(|field| {
        config
            .get(*field)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
    })
}

fn public_config(config: &Value) -> Value {
    let mut public = config.clone();
    if let Some(object) = public.as_object_mut() {
        for field in ["access_key_id", "secret_access_key", "token"] {
            object.remove(field);
        }
        object.insert(
            "has_credentials".to_string(),
            json!(secret_fields(config)),
        );
    }
    public
}

fn seal_target_config(config: &Value) -> Result<Value, BackupError> {
    if secret_fields(config) && !secretbox::encryption_enabled() {
        return Err(BackupError::Operation(
            "PINGWAF_SECRET_KEY is required before storing backup target credentials"
                .into(),
        ));
    }
    let mut sealed = config.clone();
    if let Some(object) = sealed.as_object_mut() {
        for field in ["secret_access_key", "token"] {
            if let Some(value) = object.get(field).and_then(Value::as_str) {
                object.insert(
                    field.to_string(),
                    json!(secretbox::seal_string(value)),
                );
            }
        }
    }
    Ok(sealed)
}

fn open_target_config(config: &Value) -> Result<Value, BackupError> {
    let mut opened = config.clone();
    if let Some(object) = opened.as_object_mut() {
        for field in ["secret_access_key", "token"] {
            if let Some(value) = object.get(field).and_then(Value::as_str) {
                let plain = secretbox::open_string(value).ok_or_else(|| {
                    BackupError::Operation(
                        "backup target credential cannot be decrypted".into(),
                    )
                })?;
                object.insert(field.to_string(), json!(plain));
            }
        }
    }
    Ok(opened)
}

fn target_view(row: config_backup_target::Model) -> TargetView {
    TargetView {
        id: row.id,
        kind: row.kind,
        name: row.name,
        config: public_config(&row.config),
        enabled: row.enabled,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

fn backup_metadata_view(row: BackupMetadata) -> BackupView {
    BackupView {
        id: row.id,
        scope: row.scope,
        site_id: row.site_id,
        target_id: row.target_id,
        status: row.status,
        file_name: row.file_name,
        manifest: row.manifest,
        checksum: row.checksum,
        error: row.error,
        actor: row.actor,
        size_bytes: usize::try_from(row.size_bytes).unwrap_or_default(),
        created_at: row.created_at,
        completed_at: row.completed_at,
    }
}

fn backup_view(row: config_backup::Model) -> BackupView {
    BackupView {
        id: row.id,
        scope: row.scope,
        site_id: row.site_id,
        target_id: row.target_id,
        status: row.status,
        file_name: row.file_name,
        manifest: row.manifest,
        checksum: row.checksum,
        error: row.error,
        actor: row.actor,
        size_bytes: row.payload.len(),
        created_at: row.created_at,
        completed_at: row.completed_at,
    }
}

pub async fn list_targets(
    db: &DatabaseConnection,
) -> Result<Vec<TargetView>, sea_orm::DbErr> {
    let rows = config_backup_target::Entity::find()
        .order_by_asc(config_backup_target::Column::Name)
        .all(db)
        .await?;
    Ok(rows.into_iter().map(target_view).collect())
}

pub async fn create_target(
    db: &DatabaseConnection,
    kind: &str,
    name: &str,
    config: Value,
    enabled: bool,
) -> Result<TargetView, BackupError> {
    if !matches!(kind, "s3" | "github") {
        return Err(BackupError::Format(
            "target kind must be s3 or github".into(),
        ));
    }
    let name = name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(BackupError::Format(
            "target name must contain 1-128 characters".into(),
        ));
    }
    let now = Utc::now();
    let row = config_backup_target::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set(kind.to_string()),
        name: Set(name.to_string()),
        config: Set(seal_target_config(&config)?),
        enabled: Set(enabled),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await?;
    Ok(target_view(row))
}

pub async fn update_target(
    db: &DatabaseConnection,
    id: Uuid,
    name: Option<String>,
    config: Option<Value>,
    enabled: Option<bool>,
) -> Result<TargetView, BackupError> {
    let row = config_backup_target::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or_else(|| BackupError::Format("backup target not found".into()))?;
    let mut active: config_backup_target::ActiveModel = row.clone().into();
    if let Some(name) = name {
        let name = name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(BackupError::Format(
                "target name must contain 1-128 characters".into(),
            ));
        }
        active.name = Set(name.to_string());
    }
    if let Some(enabled) = enabled {
        active.enabled = Set(enabled);
    }
    if let Some(update) = config {
        let current = open_target_config(&row.config)?;
        let mut merged = current;
        crate::config_catalog::merge_shallow(&mut merged, &update);
        // Absent secret fields keep their current values; explicit empty
        // strings clear them, which the target validation can then reject.
        active.config = Set(seal_target_config(&merged)?);
    }
    active.updated_at = Set(Utc::now());
    let updated = active.update(db).await?;
    Ok(target_view(updated))
}

pub async fn delete_target(
    db: &DatabaseConnection,
    id: Uuid,
) -> Result<(), sea_orm::DbErr> {
    config_backup_target::Entity::delete_by_id(id)
        .exec(db)
        .await?;
    Ok(())
}

pub async fn test_backup_target(
    db: &DatabaseConnection,
    id: Uuid,
) -> Result<(), BackupError> {
    let row = config_backup_target::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or_else(|| BackupError::Format("backup target not found".into()))?;
    test_target(&row.kind, &open_target_config(&row.config)?).await
}

pub async fn list_backups(
    db: &DatabaseConnection,
) -> Result<Vec<BackupView>, sea_orm::DbErr> {
    // The list needs only metadata. Reading a hundred 32 MiB envelopes just to
    // compute their lengths would needlessly allocate gigabytes.
    let rows = config_backup::Entity::find()
        .select_only()
        .columns([
            config_backup::Column::Id,
            config_backup::Column::Scope,
            config_backup::Column::SiteId,
            config_backup::Column::TargetId,
            config_backup::Column::Status,
            config_backup::Column::FileName,
            config_backup::Column::Manifest,
            config_backup::Column::Checksum,
            config_backup::Column::Error,
            config_backup::Column::Actor,
            config_backup::Column::CreatedAt,
            config_backup::Column::CompletedAt,
        ])
        .column_as(Expr::cust("octet_length(payload)"), "size_bytes")
        .order_by_desc(config_backup::Column::CreatedAt)
        .limit(100)
        .into_model::<BackupMetadata>()
        .all(db)
        .await?;
    Ok(rows.into_iter().map(backup_metadata_view).collect())
}

pub async fn load_backup(
    db: &DatabaseConnection,
    id: Uuid,
) -> Result<config_backup::Model, BackupError> {
    config_backup::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or_else(|| BackupError::Format("backup not found".into()))
}

pub async fn load_backup_view(
    db: &DatabaseConnection,
    id: Uuid,
) -> Result<BackupView, BackupError> {
    load_backup(db, id).await.map(backup_view)
}

pub async fn create_backup_record(
    db: &DatabaseConnection,
    scope: VersionScope,
    password: &str,
    actor: Option<&str>,
    target_id: Option<Uuid>,
) -> Result<BackupView, BackupError> {
    let upload = match target_id {
        Some(id) => Some((id, reserve_upload(db, id).await?)),
        None => None,
    };
    let created = create_encrypted_backup(db, scope, password).await?;
    let now = Utc::now();
    let started_at = target_id.map(|_| now);
    let row =
        config_backup::ActiveModel {
            id: Set(Uuid::new_v4()),
            scope: Set(scope.as_str().to_string()),
            site_id: Set(scope.column_value()),
            target_id: Set(target_id),
            status: Set(
                if upload.is_some() { "uploading" } else { "completed" }.to_string()
            ),
            file_name: Set(created.file_name),
            manifest: Set(created.manifest),
            payload: Set(created.payload),
            checksum: Set(created.checksum),
            error: Set(String::new()),
            actor: Set(actor.map(str::to_string)),
            created_at: Set(now),
            upload_started_at: Set(started_at),
            completed_at: Set(if upload.is_none() { Some(now) } else { None }),
        }
        .insert(db)
        .await?;
    if let Some((target_id, permit)) = upload {
        start_upload(db, row.id, target_id, now, permit);
    }
    Ok(backup_view(row))
}

/// Creates the pre-restore backup inside the restore's own serializable
/// transaction. Its insert commits or rolls back with the configuration change.
pub async fn create_pre_restore_record_in_transaction(
    txn: &DatabaseTransaction,
    scope: VersionScope,
    password: &str,
    actor: Option<&str>,
    removed_sites: &[Uuid],
) -> Result<BackupView, BackupError> {
    let created =
        create_encrypted_backup_with_connection(txn, scope, password).await?;
    let row = config_backup::ActiveModel {
        id: Set(Uuid::new_v4()),
        scope: Set(scope.as_str().to_string()),
        site_id: Set(scope.column_value()),
        target_id: Set(None),
        status: Set("completed".to_string()),
        file_name: Set(created.file_name),
        manifest: Set(created.manifest),
        payload: Set(created.payload),
        checksum: Set(created.checksum),
        error: Set(String::new()),
        actor: Set(actor.map(str::to_string)),
        created_at: Set(Utc::now()),
        upload_started_at: Set(None),
        completed_at: Set(Some(Utc::now())),
    }
    .insert(txn)
    .await?;
    if !removed_sites.is_empty() {
        txn.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres, "
            INSERT INTO backup_zip_objects(backup_id,digest,archive)
            SELECT DISTINCT ON(digest) $1,digest,archive FROM static_releases
            WHERE site_id=ANY($2::uuid[]) ORDER BY digest,site_id",
            [row.id.into(),removed_sites.to_vec().into()])).await?;
        txn.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres, "
            INSERT INTO backup_zip_releases(backup_id,site_id,digest,published_at)
            SELECT $1,site_id,digest,published_at FROM static_releases WHERE site_id=ANY($2::uuid[])",
            [row.id.into(),removed_sites.to_vec().into()])).await?;
    }
    Ok(backup_view(row))
}

pub async fn create_uploaded_backup_record(
    db: &DatabaseTransaction,
    file_name: &str,
    manifest: Value,
    payload: Vec<u8>,
    actor: Option<&str>,
) -> Result<BackupView, BackupError> {
    let scope =
        manifest
            .get("scope")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                BackupError::Format("backup manifest has no scope".into())
            })?;
    let site_id = manifest
        .get("site_id")
        .and_then(Value::as_str)
        .map(|value| {
            Uuid::parse_str(value).map_err(|_| {
                BackupError::Format("invalid site id in manifest".into())
            })
        })
        .transpose()?;
    let scope = match scope {
        "deployment" => VersionScope::Deployment,
        "global" => VersionScope::Global,
        "site" => VersionScope::Site(site_id.ok_or_else(|| {
            BackupError::Format("site backup has no site id".into())
        })?),
        _ => return Err(BackupError::Format("unknown backup scope".into())),
    };
    let checksum = manifest
        .get("ciphertext_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| BackupError::Format("missing backup checksum".into()))?
        .to_string();
    let file_name: String = file_name
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '-' | '_' | '.')
        })
        .take(128)
        .collect();
    let file_name = if file_name.is_empty() {
        "uploaded-backup.pwb.json".to_string()
    } else {
        file_name
    };
    let row = config_backup::ActiveModel {
        id: Set(Uuid::new_v4()),
        scope: Set(scope.as_str().to_string()),
        site_id: Set(scope.column_value()),
        target_id: Set(None),
        status: Set("created".to_string()),
        file_name: Set(file_name),
        manifest: Set(manifest),
        payload: Set(payload),
        checksum: Set(checksum.clone()),
        error: Set(String::new()),
        actor: Set(actor.map(str::to_string)),
        created_at: Set(Utc::now()),
        upload_started_at: Set(None),
        completed_at: Set(None),
    }
    .insert(db)
    .await?;
    // A locally re-imported encrypted envelope can inherit the original's
    // retained releases. Hold the source until both attachment tables are copied.
    let source = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres, "
        SELECT b.id FROM config_backups b WHERE b.checksum=$1 AND EXISTS
          (SELECT FROM backup_zip_objects o WHERE o.backup_id=b.id)
        ORDER BY b.id LIMIT 1 FOR KEY SHARE OF b", [checksum.into()])).await?;
    if let Some(source) = source {
        let id: Uuid = source.try_get("", "id")?;
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres, "
            INSERT INTO backup_zip_objects(backup_id,digest,archive)
            SELECT $1,digest,archive FROM backup_zip_objects WHERE backup_id=$2",
            [row.id.into(),id.into()])).await?;
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres, "
            INSERT INTO backup_zip_releases(backup_id,site_id,digest,published_at)
            SELECT $1,site_id,digest,published_at FROM backup_zip_releases WHERE backup_id=$2",
            [row.id.into(),id.into()])).await?;
    }
    Ok(backup_view(row))
}

pub async fn enqueue_upload(
    db: &DatabaseConnection,
    backup_id: Uuid,
    target_id: Uuid,
) -> Result<(), BackupError> {
    let status = config_backup::Entity::find_by_id(backup_id)
        .select_only()
        .column(config_backup::Column::Status)
        .into_tuple::<String>()
        .one(db)
        .await?
        .ok_or_else(|| BackupError::Format("backup not found".into()))?;
    if status == "uploading" {
        return Err(BackupError::Operation(
            "this backup is already being uploaded".into(),
        ));
    }
    let permit = reserve_upload(db, target_id).await?;
    let started_at = Utc::now();
    // Atomic state transition: concurrent requests, including requests from
    // another control-plane instance, cannot all claim the same upload.
    let claimed = db
        .execute_raw(sea_orm::Statement::from_sql_and_values(
            db.get_database_backend(),
            "UPDATE config_backups \
             SET target_id = $2, status = 'uploading', upload_started_at = $3, \
                 error = '', completed_at = NULL \
             WHERE id = $1 AND status <> 'uploading'",
            [backup_id.into(), target_id.into(), started_at.into()],
        ))
        .await?;
    if claimed.rows_affected() == 0 {
        return Err(BackupError::Operation(
            "this backup is already being uploaded".into(),
        ));
    }

    start_upload(db, backup_id, target_id, started_at, permit);
    Ok(())
}

async fn reserve_upload(
    db: &DatabaseConnection,
    target_id: Uuid,
) -> Result<OwnedSemaphorePermit, BackupError> {
    let permit = UPLOAD_PERMITS.clone().try_acquire_owned().map_err(|_| {
        BackupError::Operation("backup upload queue is full".into())
    })?;
    let target = config_backup_target::Entity::find_by_id(target_id)
        .one(db)
        .await?
        .ok_or_else(|| BackupError::Format("backup target not found".into()))?;
    if !target.enabled {
        return Err(BackupError::Operation(
            "the selected backup target is disabled".into(),
        ));
    }
    Ok(permit)
}

fn start_upload(
    db: &DatabaseConnection,
    backup_id: Uuid,
    target_id: Uuid,
    started_at: chrono::DateTime<Utc>,
    permit: OwnedSemaphorePermit,
) {
    let upload_db = db.clone();
    tokio::spawn(async move {
        let result = upload_backup(&upload_db, backup_id, target_id, started_at).await;
        if let Err(error) = result {
            tracing::warn!(backup_id = %backup_id, error = %error, "backup upload failed");
        }
        drop(permit);
    });
}

async fn upload_backup(
    db: &DatabaseConnection,
    backup_id: Uuid,
    target_id: Uuid,
    attempt_started_at: chrono::DateTime<Utc>,
) -> Result<(), BackupError> {
    let Some(backup) = config_backup::Entity::find_by_id(backup_id)
        .filter(config_backup::Column::Status.eq("uploading"))
        .filter(config_backup::Column::TargetId.eq(target_id))
        .filter(config_backup::Column::UploadStartedAt.eq(attempt_started_at))
        .one(db).await? else {
        return Ok(());
    };
    let result = async {
        let target = config_backup_target::Entity::find_by_id(target_id)
            .one(db)
            .await?
            .ok_or_else(|| {
                BackupError::Format("backup target not found".into())
            })?;
        if !target.enabled {
            return Err(BackupError::Operation(
                "the selected backup target is disabled".into(),
            ));
        }
        let config = open_target_config(&target.config)?;
        upload_to_target(
            &target.kind,
            &config,
            &backup.file_name,
            &backup.payload,
        )
        .await
    }
    .await;

    let (status, error) = match result {
        Ok(location) => {
            tracing::info!(backup_id = %backup_id, location = %location, "configuration backup uploaded");
            ("completed", String::new())
        },
        Err(error) => ("failed", error.to_string()),
    };
    // Fence on the exact lease claimed by this task. A late task from an older
    // attempt must not overwrite a newer retry's state.
    let changed = db
        .execute_raw(sea_orm::Statement::from_sql_and_values(
            db.get_database_backend(),
            "UPDATE config_backups SET status = $1, error = $2, completed_at = $3 \
             WHERE id = $4 AND status = 'uploading' AND upload_started_at = $5",
            [
                status.into(),
                error.into(),
                Utc::now().into(),
                backup_id.into(),
                attempt_started_at.into(),
            ],
        ))
        .await?;
    if changed.rows_affected() == 0 {
        tracing::info!(backup_id = %backup_id, "ignored completion from an expired upload attempt");
    }
    Ok(())
}

/// Marks abandoned upload leases as failed so they can be retried. Called at
/// startup and periodically; a process crash cannot leave a record uploading
/// forever.
pub async fn reset_stale_uploads(
    db: &DatabaseConnection,
) -> Result<u64, sea_orm::DbErr> {
    let cutoff = Utc::now() - chrono::Duration::minutes(15);
    let result = db
        .execute_raw(sea_orm::Statement::from_sql_and_values(
            db.get_database_backend(),
            "UPDATE config_backups SET status = 'failed', \
             error = 'upload lease expired', completed_at = $1 \
             WHERE status = 'uploading' \
                AND (upload_started_at IS NULL OR upload_started_at < $2)",
            [Utc::now().into(), cutoff.into()],
        ))
        .await?;
    Ok(result.rows_affected())
}

/// Applies the same age and per-scope bounds to backup records as to version
/// history. Pre-restore backups cannot accumulate without limit.
pub async fn prune_backups(
    db: &DatabaseConnection,
) -> Result<u64, sea_orm::DbErr> {
    let cutoff = Utc::now() - chrono::Duration::days(30);
    let result = db
        .execute_raw(sea_orm::Statement::from_sql_and_values(
            db.get_database_backend(),
            "WITH ranked AS (\
                 SELECT id, ROW_NUMBER() OVER (\
                     PARTITION BY scope, site_id ORDER BY created_at DESC\
                 ) AS position FROM config_backups\
             )\
             DELETE FROM config_backups WHERE created_at < $1 \
                OR id IN (SELECT id FROM ranked WHERE position > 50)",
            [cutoff.into()],
        ))
        .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL database"]
    async fn deployment_version_rollback_preserves_an_absent_sites_zip_postgres() {
        use sea_orm_migration::MigratorTrait;

        let db = sea_orm::Database::connect(std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap()).await.unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let version = crate::config_history::record_version(&db, VersionScope::Deployment, "test", None, "")
            .await.unwrap().unwrap();
        let user = Uuid::new_v4();
        let site = Uuid::new_v4();
        db.execute_unprepared(&format!("
            INSERT INTO users(id,email,password_hash,created_at,updated_at)
            VALUES ('{user}','zip@example.test','unused',now(),now());
            INSERT INTO sites(id,user_id,name,domain,created_at,updated_at)
            VALUES ('{site}','{user}','ZIP','retained.test',now(),now());
            INSERT INTO static_releases(site_id,digest,archive,published_at)
            SELECT '{site}',encode(sha256(v),'hex'),v,now() FROM (VALUES ('release'::bytea)) AS fixture(v);
        ")).await.unwrap();
        crate::config_history::rollback(&db, version, None).await.unwrap();
        let row = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres, "
            SELECT r.archive FROM sites s JOIN static_releases r ON r.site_id=s.id WHERE s.id=$1",
            [site.into()])).await.unwrap().unwrap();
        assert_eq!(row.try_get::<Vec<u8>>("", "archive").unwrap(), b"release");
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL database"]
    async fn reimported_backup_retains_zip_until_its_own_expiry_postgres() {
        use sea_orm::TransactionTrait;
        use sea_orm_migration::MigratorTrait;

        let db = sea_orm::Database::connect(std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap()).await.unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let original = create_backup_record(&db, VersionScope::Deployment, &Uuid::new_v4().to_string(), None, None)
            .await.unwrap();
        let source = load_backup(&db, original.id).await.unwrap();
        let site = Uuid::new_v4();
        let txn = db.begin().await.unwrap();
        txn.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres, "
            INSERT INTO backup_zip_objects SELECT $1,encode(sha256(v),'hex'),v
            FROM (VALUES (convert_to('retention fixture','UTF8'))) AS fixture(v)",
            [source.id.into()])).await.unwrap();
        txn.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres, "
            INSERT INTO backup_zip_releases SELECT backup_id,$2,digest,now() FROM backup_zip_objects WHERE backup_id=$1",
            [source.id.into(), site.into()])).await.unwrap();
        let imported = create_uploaded_backup_record(&txn, &source.file_name, source.manifest, source.payload, None)
            .await.unwrap();
        txn.commit().await.unwrap();
        for (removed, remaining) in [(source.id, 1_i64), (imported.id, 0)] {
            config_backup::Entity::delete_by_id(removed).exec(&db).await.unwrap();
            let row = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres, "
                SELECT (SELECT count(*) FROM backup_zip_objects) AS objects,
                       (SELECT count(*) FROM backup_zip_releases WHERE backup_id=$1 AND site_id=$2) AS releases",
                [imported.id.into(), site.into()])).await.unwrap().unwrap();
            assert_eq!(row.try_get::<i64>("", "objects").unwrap(), remaining);
            assert_eq!(row.try_get::<i64>("", "releases").unwrap(), remaining);
        }
    }

    #[tokio::test]
    #[ignore = "requires a fresh disposable PostgreSQL database"]
    async fn restores_large_managed_archive_from_its_backup_attachment_postgres() {
        use crate::config_restore::{
            RestoreOptions, apply_restore, prepare_restore,
        };
        use sea_orm::TransactionTrait;
        use sea_orm_migration::MigratorTrait;
        use sha2::{Digest, Sha256};
        use std::io::{Cursor, Write};
        let db = sea_orm::Database::connect(
            std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap(),
        )
        .await
        .unwrap();
        let fresh = db
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT to_regclass('sites') IS NULL AS fresh",
            ))
            .await
            .unwrap()
            .unwrap();
        assert!(fresh.try_get::<bool>("", "fresh").unwrap());
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let user = Uuid::new_v4();
        let site = Uuid::new_v4();
        let mut pack = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        pack.start_file("index.html", opts).unwrap();
        pack.write_all(&vec![b'z'; pingwaf_content::MAX_UPLOAD])
            .unwrap();
        let archive = pack.finish().unwrap().into_inner();
        assert!(archive.len() > pingwaf_content::MAX_UPLOAD);
        let digest = hex::encode(Sha256::digest(&archive));
        db.execute_unprepared(&format!("INSERT INTO users(id,email,password_hash,created_at,updated_at)
            VALUES('{user}','large-zip@example.test','unused',now(),now());
            INSERT INTO sites(id,user_id,name,domain,ingress_port,ingress_protocol,status,site_handler,created_at,updated_at)
            VALUES('{site}','{user}','large','large.example.test',18088,'http','paused',jsonb_build_object('kind','zip','digest','{digest}'),now(),now());")).await.unwrap();
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO static_releases(site_id,digest,archive) VALUES($1,$2,$3)",
            [site.into(), digest.clone().into(), archive.clone().into()],
        ))
        .await
        .unwrap();
        let scope = VersionScope::Site(site);
        let mut snapshot = crate::config_history::capture_site_snapshot(&db, site)
            .await
            .unwrap();
        let legacy = snapshot["tables"]["sites"][0].as_object_mut().unwrap();
        assert!(legacy.remove("target_tags").is_some());
        assert!(legacy.remove("forwarded_headers").is_some());
        db.execute_unprepared(&format!("UPDATE sites SET target_tags=ARRAY['west'],forwarded_headers='off' WHERE id='{site}'")).await.unwrap();
        let tx = db.begin().await.unwrap();
        let backup = create_pre_restore_record_in_transaction(
            &tx,
            scope,
            &Uuid::new_v4().to_string(),
            None,
            &[site],
        )
        .await
        .unwrap();
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "DELETE FROM static_releases WHERE site_id=$1",
            [site.into()],
        ))
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let tx = db.begin().await.unwrap();
        let plan = prepare_restore(
            &tx,
            scope,
            &snapshot,
            RestoreOptions {
                source_backup_id: Some(backup.id),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        apply_restore(&tx, plan).await.unwrap();
        tx.commit().await.unwrap();
        let row=db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT archive FROM static_releases WHERE site_id=$1 AND digest=$2",[site.into(),digest.into()])).await.unwrap().unwrap();
        assert_eq!(row.try_get::<Vec<u8>>("", "archive").unwrap(), archive);
        let restored = crate::models::site::Entity::find_by_id(site).one(&db).await.unwrap().unwrap();
        assert!(restored.target_tags.is_empty());
        assert_eq!(restored.forwarded_headers, "append");
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL database"]
    async fn backup_upload_lease_postgres() {
        use sea_orm::PaginatorTrait;
        use sea_orm_migration::MigratorTrait;

        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap();
        let db = sea_orm::Database::connect(url).await.unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let target = create_target(&db, "s3", "lease test", json!({}), true)
            .await.unwrap();
        let held = UPLOAD_PERMITS.clone().try_acquire_many_owned(2).unwrap();
        let key = Uuid::new_v4().to_string();
        let err = create_backup_record(&db, VersionScope::Global, &key, None, Some(target.id))
            .await.err().expect("full queue must reject creation");
        assert!(err.to_string().contains("queue is full"));
        assert_eq!(config_backup::Entity::find().count(&db).await.unwrap(), 0);
        let local = create_backup_record(&db, VersionScope::Global, &key, None, None).await.unwrap();
        assert_eq!(local.status, "completed");
        assert!(enqueue_upload(&db, local.id, target.id).await.is_err());
        assert_eq!(load_backup(&db, local.id).await.unwrap().status, "completed");
        drop(held);

        let latest = Utc::now();
        let stale = latest - chrono::Duration::minutes(20);
        let mut row: config_backup::ActiveModel = load_backup(&db, local.id).await.unwrap().into();
        row.status = Set("uploading".into());
        row.target_id = Set(Some(target.id));
        row.upload_started_at = Set(Some(latest));
        row.update(&db).await.unwrap();
        // Missing credentials make an attempted delivery fail locally. A stale
        // worker must not start that delivery or mark the current lease failed.
        upload_backup(&db, local.id, target.id, stale).await.unwrap();
        assert_eq!(load_backup(&db, local.id).await.unwrap().status, "uploading");
        upload_backup(&db, local.id, target.id, latest).await.unwrap();
        assert_eq!(load_backup(&db, local.id).await.unwrap().status, "failed");
    }

    #[test]
    fn public_target_config_never_contains_credentials() {
        let public = public_config(&json!({
            "bucket": "backups",
            "access_key_id": "key-id",
            "secret_access_key": "secret",
        }));
        assert!(public.get("access_key_id").is_none());
        assert!(public.get("secret_access_key").is_none());
        assert_eq!(public["has_credentials"], json!(true));
    }
}
