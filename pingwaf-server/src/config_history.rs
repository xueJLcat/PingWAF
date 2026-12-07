//! Configuration version capture, retention and rollback.
//!
//! The public surface stays small for the REST, CLI and gRPC callers. Snapshot
//! layout and table coverage live in `config_catalog`; validation and the
//! transactional write live in `config_restore`.

use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbErr,
    EntityTrait, IsolationLevel, QueryFilter, QueryOrder, QuerySelect, Set,
    TransactionTrait,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config_catalog::{self, rows_for};
use crate::config_restore::{self, RestoreOptions};
use crate::models::config_version;

pub use crate::config_catalog::VersionScope;

pub const MAX_VERSIONS_PER_SCOPE: u64 = 50;
pub const VERSION_RETENTION_DAYS: i64 = 30;
pub const MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RollbackOutcome {
    pub restored_version: i64,
    pub scope: VersionScope,
    pub new_version: Option<i64>,
    pub pre_rollback_version: Option<i64>,
    pub shared_certificate_sites: Vec<Uuid>,
}

/// Captures one scope. `include_secrets` is only for an encrypted backup; the
/// ordinary, API-readable version history always uses `false`.
pub async fn capture_snapshot(
    db: &DatabaseConnection,
    scope: VersionScope,
    include_secrets: bool,
) -> Result<Value, DbErr> {
    config_catalog::capture(db, scope, include_secrets).await
}

pub async fn capture_site_snapshot(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Value, DbErr> {
    capture_snapshot(db, VersionScope::Site(site_id), false).await
}

pub async fn capture_global_snapshot(
    db: &DatabaseConnection,
) -> Result<Value, DbErr> {
    capture_snapshot(db, VersionScope::Global, false).await
}

pub async fn capture_deployment_snapshot(
    db: &DatabaseConnection,
    include_secrets: bool,
) -> Result<Value, DbErr> {
    capture_snapshot(db, VersionScope::Deployment, include_secrets).await
}

pub fn summarise(snapshot: &Value) -> Value {
    let mut summary = serde_json::Map::new();
    let schema = snapshot.get("schema").and_then(Value::as_i64).unwrap_or(1);
    if let Some(tables) = snapshot.get("tables").and_then(Value::as_object) {
        let tables: std::collections::BTreeMap<String, Value> = tables
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        for name in tables.keys() {
            if let Ok(Some(rows)) = rows_for(schema, &tables, name) {
                if !rows.is_empty() {
                    summary.insert(name.clone(), json!(rows.len()));
                }
            }
        }
    }
    if schema == 1 && snapshot.get("site").is_some_and(Value::is_object) {
        summary.insert("sites".to_string(), json!(1));
    }
    Value::Object(summary)
}

/// Every writer of restorable global settings takes this lock before its
/// first data read. READ COMMITTED then sees the preceding writer's commit.
pub(crate) async fn begin_global_change(db: &DatabaseConnection) -> Result<DatabaseTransaction, DbErr> {
    let tx = db.begin_with_config(Some(IsolationLevel::ReadCommitted), None).await?;
    lock_global_changes(&tx).await?;
    Ok(tx)
}

pub(crate) async fn lock_global_changes(tx: &DatabaseTransaction) -> Result<(), DbErr> {
    tx.execute_raw(sea_orm::Statement::from_sql_and_values(
        tx.get_database_backend(),
        "SELECT pg_advisory_xact_lock(hashtext($1))",
        [VersionScope::Global.describe().into()],
    )).await?;
    Ok(())
}

pub(crate) async fn record_global_change(
    tx: &DatabaseTransaction, source: &str, actor: Option<&str>,
) -> Result<Option<i64>, DbErr> {
    record_version_in(tx, VersionScope::Global, source, actor, "").await
}

pub(crate) async fn commit_global_change(tx: DatabaseTransaction, actor: &str) -> Result<(), DbErr> {
    record_global_change(&tx, config_version::source::API, Some(actor)).await?;
    tx.commit().await
}

/// Serialize edits to a site's restorable data before reading or changing any
/// of its rows. Locks on multiple sites must be acquired in UUID order.
pub(crate) async fn lock_site_change(
    tx: &DatabaseTransaction,
    id: Uuid,
) -> Result<(), DbErr> {
    tx.query_one_raw(sea_orm::Statement::from_sql_and_values(
        tx.get_database_backend(),
        "SELECT id FROM sites WHERE id = $1 FOR UPDATE",
        [id.into()],
    ))
    .await?;
    Ok(())
}

pub(crate) async fn begin_site_change(
    db: &DatabaseConnection,
    id: Uuid,
) -> Result<DatabaseTransaction, DbErr> {
    let tx = db
        .begin_with_config(Some(IsolationLevel::ReadCommitted), None)
        .await?;
    lock_site_change(&tx, id).await?;
    Ok(tx)
}

/// Lock in one order for site and deployment restores, including the sites
/// about to be removed. Return only sites that will exist after application.
pub(crate) async fn lock_restore_sites(
    tx: &DatabaseTransaction,
    plan: &config_restore::RestorePlan,
) -> Result<Vec<Uuid>, DbErr> {
    let mut restored = Vec::new();
    for table in &plan.tables {
        if table.spec.name == "sites" {
            for row in &table.rows {
                restored.push(
                    serde_json::from_value::<Uuid>(row["id"].clone()).map_err(
                        |error| {
                            DbErr::Custom(format!(
                                "invalid restored site id: {error}"
                            ))
                        },
                    )?,
                );
            }
        }
    }
    restored.sort_unstable();
    restored.dedup();
    let mut locked = restored.clone();
    locked.extend_from_slice(&plan.prune_site_ids);
    locked.sort_unstable();
    locked.dedup();
    for id in locked {
        lock_site_change(tx, id).await?;
    }
    Ok(restored)
}

pub(crate) async fn record_restored_sites(
    tx: &DatabaseTransaction,
    sites: &[Uuid],
    source: &str,
    actor: Option<&str>,
) -> Result<(), DbErr> {
    for id in sites {
        record_version_in(tx, VersionScope::Site(*id), source, actor, "")
            .await?;
    }
    Ok(())
}

pub(crate) async fn record_site_change(
    tx: &DatabaseTransaction,
    id: Uuid,
    actor: Option<&str>,
) -> Result<Option<i64>, DbErr> {
    record_version_in(
        tx,
        VersionScope::Site(id),
        config_version::source::API,
        actor,
        "",
    )
    .await
}

pub(crate) async fn commit_site_change(
    tx: DatabaseTransaction,
    id: Uuid,
    actor: &str,
) -> Result<(), DbErr> {
    record_site_change(&tx, id, Some(actor)).await?;
    tx.commit().await
}

pub(crate) fn restorable_snapshot_hash(
    snapshot: &Value,
) -> Result<String, DbErr> {
    let legacy = snapshot.get("schema").and_then(Value::as_i64) == Some(1)
        || snapshot.get("site").is_some();
    let mut tables = snapshot["tables"].clone();
    if legacy {
        if let Some(tables) = tables.as_object_mut() {
            if let Some(site) =
                snapshot.get("site").filter(|row| row.is_object())
            {
                tables.entry("sites").or_insert_with(|| json!([site]));
            }
            for value in tables.values_mut() {
                if value.is_object() {
                    *value = json!([value.take()]);
                }
            }
        }
    }
    tables.sort_all_objects();
    if let Some(tables) = tables.as_object_mut() {
        // A new catalog can add an empty table without changing that site's configuration.
        tables.retain(|_, rows| {
            !rows.is_null() && !rows.as_array().is_some_and(Vec::is_empty)
        });
        for (name, table) in tables.iter_mut() {
            let Some(rows) = table.as_array_mut() else {
                continue;
            };
            for row in rows.iter_mut().filter_map(Value::as_object_mut) {
                // Saving the same settings updates these audit fields.
                row.remove("updated_at");
                row.remove("created_at");
                match name.as_str() {
                    // The restore path gives these missing legacy fields the
                    // same values. Keep explicit cache gates and custom values.
                    "sites" => {
                        if row.get("cache_enabled") == Some(&Value::Null) {
                            row.remove("cache_enabled");
                        }
                        if row.get("response_compression_enabled") == Some(&Value::Bool(false)) {
                            row.remove("response_compression_enabled");
                        }
                    }
                    "site_upstreams" => {
                        row.remove("health_status");
                        if row.get("name").and_then(Value::as_str) == Some("") {
                            row.remove("name");
                        }
                    }
                    "cache_rules" if row.get("disk_quota_mb").and_then(Value::as_i64) == Some(0) => {
                        row.remove("disk_quota_mb");
                    }
                    _ => {},
                }
            }
            // Some tables order by status code, which can tie across scopes.
            rows.sort_by_cached_key(Value::to_string);
        }
    }
    let bytes = serde_json::to_vec(&tables)
        .map_err(|error| DbErr::Custom(error.to_string()))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

pub async fn record_version(
    db: &DatabaseConnection,
    scope: VersionScope,
    source: &str,
    actor: Option<&str>,
    config_hash: &str,
) -> Result<Option<i64>, DbErr> {
    // Every table in one snapshot comes from the same PostgreSQL view. The
    // previous sequence of independent reads could mix two concurrent edits.
    // Read-write: the snapshot and its insert now share this transaction.
    let txn = match scope {
        VersionScope::Global => begin_global_change(db).await?,
        VersionScope::Site(id) => begin_site_change(db, id).await?,
        VersionScope::Deployment => db.begin_with_config(Some(IsolationLevel::RepeatableRead), None).await?,
    };
    let recorded =
        record_version_in(&txn, scope, source, actor, config_hash).await?;
    txn.commit().await?;
    Ok(recorded)
}

/// [`record_version`] on a caller-owned connection or transaction.
///
/// Rollback uses this to record its pre-rollback snapshot inside the same
/// transaction that holds the advisory lock, so the archived version and the
/// restore cannot observe different states.
pub(crate) async fn record_version_in<C: ConnectionTrait>(
    db: &C,
    scope: VersionScope,
    source: &str,
    actor: Option<&str>,
    config_hash: &str,
) -> Result<Option<i64>, DbErr> {
    let snapshot = config_catalog::capture(db, scope, false).await?;
    let config_hash = if matches!(scope, VersionScope::Global | VersionScope::Site(_)) {
        let hash = restorable_snapshot_hash(&snapshot)?;
        if let Some(previous) = latest_version(db, scope).await? {
            // Earlier versions fingerprinted a node payload; compare their
            // stored content once when transitioning to snapshot hashes.
            if previous.config_hash == hash || restorable_snapshot_hash(&previous.snapshot)? == hash {
                return Ok(None);
            }
        }
        hash
    } else {
        config_hash.to_owned()
    };

    let snapshot_bytes = serde_json::to_vec(&snapshot)
        .map(|bytes| bytes.len())
        .unwrap_or_default();
    if snapshot_bytes > MAX_SNAPSHOT_BYTES {
        tracing::warn!(
            scope = %scope.describe(),
            bytes = snapshot_bytes,
            threshold = MAX_SNAPSHOT_BYTES,
            "configuration snapshot exceeds the expected size"
        );
    }
    let summary = summarise(&snapshot);
    let row = config_version::ActiveModel {
        id: Default::default(),
        site_id: Set(scope.column_value()),
        scope: Set(scope.as_str().to_string()),
        config_hash: Set(config_hash),
        source: Set(source.to_string()),
        actor: Set(actor.map(str::to_string)),
        summary: Set(Some(summary)),
        snapshot: Set(snapshot),
        created_at: Set(Utc::now()),
    }
    .insert(db)
    .await?;

    prune_scope(db, scope).await?;
    tracing::info!(
        version = row.id,
        scope = %scope.describe(),
        %source,
        "configuration version recorded"
    );
    Ok(Some(row.id))
}

pub async fn latest_version<C: ConnectionTrait>(
    db: &C,
    scope: VersionScope,
) -> Result<Option<config_version::Model>, DbErr> {
    let mut query = config_version::Entity::find()
        .filter(config_version::Column::Scope.eq(scope.as_str()))
        .order_by_desc(config_version::Column::Id)
        .limit(1);
    query = match scope.column_value() {
        Some(site_id) => {
            query.filter(config_version::Column::SiteId.eq(site_id))
        },
        None => query.filter(config_version::Column::SiteId.is_null()),
    };
    query.one(db).await
}

/// Applies the retention policy to every scope: drop rows older than 30 days
/// and keep only the newest 50 rows per `(scope, site_id)` partition.
///
/// Used at startup, by the daily monitor and by the manual prune endpoint, so
/// a scope that has not changed recently is cleaned too.
pub async fn prune_expired(db: &DatabaseConnection) -> Result<u64, DbErr> {
    let cutoff = Utc::now() - chrono::Duration::days(VERSION_RETENTION_DAYS);
    let stmt = sea_orm::Statement::from_sql_and_values(
        db.get_database_backend(),
        "WITH ranked AS (\
             SELECT id, ROW_NUMBER() OVER (\
                 PARTITION BY scope, site_id ORDER BY id DESC\
             ) AS position FROM config_versions\
         )\
         DELETE FROM config_versions WHERE created_at < $1 \
            OR id IN (SELECT id FROM ranked WHERE position > $2)",
        [cutoff.into(), MAX_VERSIONS_PER_SCOPE.into()],
    );
    let result = db.execute_raw(stmt).await?;
    Ok(result.rows_affected())
}

async fn prune_scope<C: ConnectionTrait>(db: &C, scope: VersionScope) -> Result<(), DbErr> {
    let cutoff = Utc::now() - chrono::Duration::days(VERSION_RETENTION_DAYS);
    let sql = "\
        DELETE FROM config_versions \
        WHERE scope = $1 AND site_id IS NOT DISTINCT FROM $2 \
          AND (created_at < $3 \
               OR id NOT IN (\
                   SELECT id FROM config_versions \
                   WHERE scope = $1 AND site_id IS NOT DISTINCT FROM $2 \
                   ORDER BY id DESC LIMIT $4))";
    let stmt = sea_orm::Statement::from_sql_and_values(
        db.get_database_backend(),
        sql,
        [
            scope.as_str().into(),
            scope.column_value().into(),
            cutoff.into(),
            MAX_VERSIONS_PER_SCOPE.into(),
        ],
    );
    db.execute_raw(stmt).await?;
    Ok(())
}

/// Restores a stored version and records the result in the same transaction.
pub async fn rollback(
    db: &DatabaseConnection,
    version_id: i64,
    actor: Option<&str>,
) -> Result<RollbackOutcome, DbErr> {
    rollback_with_agents(
        db,
        &crate::grpc::AgentRegistry::new(),
        version_id,
        actor,
    )
    .await
    .map_err(DbErr::from)
}

pub async fn rollback_with_agents(
    db: &DatabaseConnection,
    agents: &crate::grpc::AgentRegistry,
    version_id: i64,
    actor: Option<&str>,
) -> Result<RollbackOutcome, config_restore::RestoreError> {
    let version = config_version::Entity::find_by_id(version_id)
        .one(db)
        .await?
        .ok_or_else(|| {
            DbErr::RecordNotFound(format!("version {version_id} not found"))
        })?;
    let scope = match version.site_id {
        Some(site_id) => VersionScope::Site(site_id),
        None if version.scope == VersionScope::Deployment.as_str() => {
            VersionScope::Deployment
        },
        None => VersionScope::Global,
    };

    let txn = db
        .begin_with_config(Some(sea_orm::IsolationLevel::Serializable), None)
        .await?;
    if scope == VersionScope::Deployment {
        lock_global_changes(&txn).await?;
    }
    // Serialise rollbacks per scope: a second rollback waits here instead of
    // recording and applying against a state the first one is about to
    // replace. The lock is released when the transaction ends.
    txn.execute_raw(sea_orm::Statement::from_sql_and_values(
        txn.get_database_backend(),
        "SELECT pg_advisory_xact_lock(hashtext($1))",
        [scope.describe().to_string().into()],
    ))
    .await?;

    // Archive the live state before changing it, inside the locked
    // transaction: the archived "before" snapshot and the restore then see
    // the same state. If this fails, the rollback stops here rather than
    // proceeding without a way back.
    if let VersionScope::Site(id) = scope {
        lock_site_change(&txn, id).await?;
    }
    let pre_rollback_version =
        record_version_in(&txn, scope, "pre-rollback", actor, "")
            .await?;
    let plan = config_restore::prepare_restore_with_agents(
        &txn,
        agents,
        scope,
        &version.snapshot,
        RestoreOptions::default(),
    )
    .await?;
    let restored_sites = lock_restore_sites(&txn, &plan).await?;
    let restore = config_restore::apply_restore(&txn, plan).await?;
    if let VersionScope::Site(id) = scope {
        txn.execute_raw(sea_orm::Statement::from_sql_and_values(txn.get_database_backend(),
            "UPDATE sites SET updated_at = now() WHERE id = $1", [id.into()])).await?;
    }
    if scope == VersionScope::Deployment {
        record_restored_sites(&txn, &restored_sites, config_version::source::ROLLBACK, actor).await?;
        record_global_change(&txn, config_version::source::ROLLBACK, actor).await?;
    }
    let new_version = record_version_in(&txn, scope, config_version::source::ROLLBACK, actor, "").await?;
    txn.commit().await?;

    tracing::info!(
        restored = version.id,
        scope = %scope.describe(),
        actor = actor.unwrap_or("unknown"),
        "configuration rolled back"
    );

    Ok(RollbackOutcome {
        restored_version: version.id,
        scope,
        new_version,
        pre_rollback_version,
        shared_certificate_sites: restore.shared_certificate_sites,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_hash_tracks_settings_across_audit_times_and_row_order() {
        let before = json!({"tables":{"error_pages":[
            {"id":"a","body":"old","updated_at":"t1"},
            {"id":"b","body":"other","updated_at":"t2"}]}});
        let mut after = json!({"tables":{"error_pages":[
            {"id":"b","body":"other","updated_at":"t3"},
            {"id":"a","body":"old","updated_at":"t4"}]}});
        assert_eq!(restorable_snapshot_hash(&before).unwrap(), restorable_snapshot_hash(&after).unwrap());
        after["tables"]["error_pages"][1]["body"] = json!("new");
        assert_ne!(restorable_snapshot_hash(&before).unwrap(), restorable_snapshot_hash(&after).unwrap());
    }

    #[test]
    fn legacy_site_defaults_have_the_same_history_hash() {
        let legacy = json!({"schema":1,"site":{"id":"s"},"tables":{
            "site_upstreams":{"id":"u"}, "cache_rules":{"id":"c"}
        }});
        let mut current = json!({"schema":6,"tables":{
            "sites":[{"id":"s","cache_enabled":null,"response_compression_enabled":false}],
            "site_upstreams":[{"id":"u","name":""}],
            "cache_rules":[{"id":"c","disk_quota_mb":0}]
        }});
        let original = restorable_snapshot_hash(&legacy).unwrap();
        assert_eq!(original, restorable_snapshot_hash(&current).unwrap());
        for (table, field, value) in [("sites","cache_enabled",json!(false)),
            ("sites","response_compression_enabled",json!(true)),
            ("site_upstreams","name",json!("custom")), ("cache_rules","disk_quota_mb",json!(100))] {
            let old = current["tables"][table][0][field].clone();
            current["tables"][table][0][field] = value;
            assert_ne!(original, restorable_snapshot_hash(&current).unwrap());
            current["tables"][table][0][field] = old;
        }
    }

    #[test]
    fn summaries_count_arrays_and_v1_singletons() {
        let snapshot = json!({
            "schema": 1,
            "site": null,
            "tables": {
                "rules": [{"id": "1"}, {"id": "2"}],
                "defense_settings": {"id": 1},
                "origin_settings": null,
                "rule_groups": [],
            }
        });
        let summary = summarise(&snapshot);
        assert_eq!(summary["rules"], json!(2));
        assert_eq!(summary["defense_settings"], json!(1));
        assert!(summary.get("origin_settings").is_none());
        assert!(summary.get("rule_groups").is_none());
    }

    #[test]
    fn scopes_have_stable_persisted_names() {
        let id = Uuid::new_v4();
        assert_eq!(VersionScope::Site(id).column_value(), Some(id));
        assert_eq!(VersionScope::Global.column_value(), None);
        assert_eq!(VersionScope::Deployment.as_str(), "deployment");
        assert_eq!(crate::config_catalog::SNAPSHOT_SCHEMA, 7);
    }
}
