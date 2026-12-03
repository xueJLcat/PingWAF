//! Binds static-site confirmations and asynchronous node receipts to a site UUID.
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::get,
};
use sea_orm::{
    ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, EntityTrait,
    Statement, TransactionTrait,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{
    common::{Pagination, load_site_read, require_write},
    error::ApiError,
    state::AppState,
};
use crate::{auth::AuthUser, models::site};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/sites/{id}/static-write-token", get(write_token))
        .route("/sites/{id}/static-delete-preview", get(delete_preview))
        .route("/static-site-operations", get(list))
        .route("/static-site-operations/{id}", get(get_operation))
}

pub(crate) async fn lock_scope(
    tx: &DatabaseTransaction,
    owner: Uuid,
) -> Result<(), ApiError> {
    tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "INSERT INTO static_assignment_scopes(owner_id) VALUES($1) ON CONFLICT DO NOTHING", [owner.into()])).await.map_err(super::sites::map_site_domain_conflict)?;
    tx.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT revision FROM static_assignment_scopes WHERE owner_id=$1 FOR UPDATE", [owner.into()])).await.map_err(super::sites::map_site_domain_conflict)?;
    Ok(())
}

pub(crate) async fn scope_token(
    db: &impl ConnectionTrait,
    owner: Uuid,
) -> Result<String, ApiError> {
    let row = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT jsonb_build_array(coalesce((SELECT revision FROM static_assignment_scopes WHERE owner_id=$1),0),
         (SELECT jsonb_agg(a.id ORDER BY a.id) FROM agents a JOIN api_keys k ON k.id=a.api_key_id
          WHERE k.user_id=$1 AND (k.expires_at IS NULL OR k.expires_at>now())
          AND (cardinality(k.permissions)=0 OR 'agent'=ANY(k.permissions))))::text AS token",
        [owner.into()])).await?.ok_or_else(|| ApiError::internal("missing assignment scope"))?;
    Ok(fingerprint(&row.try_get::<String>("", "token")?))
}

pub(crate) async fn site_token(
    db: &impl ConnectionTrait,
    id: Uuid,
) -> Result<String, ApiError> {
    let row = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT jsonb_build_array(s.id,s.user_id,s.name,s.domain,s.alternate_domains,s.status,
         s.ingress_port,s.ingress_protocol,s.additional_ingresses,s.site_handler,s.target_tags,s.forwarded_headers,
         (SELECT jsonb_agg(jsonb_build_array(b.id,b.updated_at) ORDER BY b.id) FROM site_certificates b WHERE b.site_id=s.id),
         (SELECT jsonb_agg(jsonb_build_array(b.certificate_id,c.updated_at) ORDER BY b.certificate_id)
          FROM site_certificate_links b JOIN site_certificates c ON c.id=b.certificate_id WHERE b.site_id=s.id),
         (SELECT jsonb_build_array(x.https_enabled,x.self_signed,x.certificate_id,c.updated_at)
          FROM site_ssl x LEFT JOIN site_certificates c ON c.id=x.certificate_id WHERE x.site_id=s.id),
         (SELECT jsonb_agg(n.agent_id ORDER BY n.agent_id) FROM static_site_target_nodes n WHERE n.site_id=s.id),
         coalesce(v.revision,0))::text AS material
         FROM sites s LEFT JOIN static_assignment_scopes v ON v.owner_id=s.user_id WHERE s.id=$1",
        [id.into()])).await?.ok_or_else(|| ApiError::NotFound("site not found".into()))?;
    Ok(fingerprint(&row.try_get::<String>("", "material")?))
}

fn fingerprint(material: &str) -> String {
    hex::encode(Sha256::digest(material.as_bytes()))
}

pub(crate) async fn check_site_token(
    tx: &DatabaseTransaction,
    id: Uuid,
    expected: &str,
) -> Result<(), ApiError> {
    if site_token(tx, id).await? != expected {
        return Err(ApiError::Conflict("The site or its node assignments changed. Review the current configuration.".into()));
    }
    Ok(())
}

pub(super) fn is_static(row: &site::Model) -> bool {
    matches!(
        row.site_handler.as_ref().and_then(|v| v["kind"].as_str()),
        Some("zip" | "static")
    )
}

async fn static_site(
    db: &impl ConnectionTrait,
    user: &AuthUser,
    id: Uuid,
) -> Result<site::Model, ApiError> {
    let row = load_site_read(db, id, user).await?;
    require_write(user)?;
    if !is_static(&row) {
        return Err(ApiError::NotFound("static site not found".into()));
    }
    Ok(row)
}

async fn write_token(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    static_site(&state.db, &user, id).await?;
    Ok(Json(json!({"token":site_token(&state.db,id).await?})))
}

async fn delete_preview(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let tx = state
        .db
        .begin_with_config(
            Some(sea_orm::IsolationLevel::RepeatableRead),
            Some(sea_orm::AccessMode::ReadOnly),
        )
        .await?;
    static_site(&tx, &user, id).await?;
    let result = deletion_impact(&tx, id).await?;
    tx.commit().await?;
    Ok(Json(result))
}

async fn deletion_impact(
    tx: &DatabaseTransaction,
    id: Uuid,
) -> Result<Value, ApiError> {
    let row=tx.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT
         (SELECT coalesce(jsonb_agg(v ORDER BY v::text),'[]') FROM
            (SELECT jsonb_build_array('zip',digest,published_at) v FROM static_releases WHERE site_id=$1 UNION ALL
             SELECT jsonb_build_array(directory_id,digest,published_at) FROM static_directory_versions WHERE site_id=$1) a) AS versions,
         (SELECT coalesce(jsonb_agg(jsonb_build_array(id,revision) ORDER BY id),'[]') FROM static_workspaces WHERE site_id=$1 AND expires_at>now()) AS drafts",
        [id.into()])).await?.ok_or_else(||ApiError::internal("missing deletion impact"))?;
    let versions: Value = row.try_get("", "versions")?;
    let drafts: Value = row.try_get("", "drafts")?;
    let targets = targets(tx, id).await?;
    let token = fingerprint(
        &json!([site_token(tx, id).await?, versions, drafts, targets])
            .to_string(),
    );
    Ok(
        json!({"token":token,"versions":versions.as_array().map_or(0,Vec::len),"drafts":drafts.as_array().map_or(0,Vec::len),"targets":targets}),
    )
}

pub(crate) async fn targets(
    tx: &DatabaseTransaction,
    id: Uuid,
) -> Result<Vec<Value>, DbErr> {
    tx.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT a.id,coalesce(a.display_name,a.hostname) AS name,
         (SELECT jsonb_agg(jsonb_build_object('port',c.port,'protocol',c.protocol) ORDER BY c.port)
          FROM site_listener_claims(s.ingress_port,s.ingress_protocol,s.additional_ingresses) c) entries
         FROM static_site_target_nodes n JOIN sites s ON s.id=n.site_id JOIN agents a ON a.id=n.agent_id
         WHERE s.id=$1 ORDER BY a.id",
        [id.into()])).await?.iter().map(|r| Ok(json!({"node_id":r.try_get::<Uuid>("","id")?,"name":r.try_get::<String>("","name")?,
            "entries":r.try_get::<Value>("","entries")?, "state":"pending"}))).collect()
}

pub(crate) async fn record_publication(
    tx: &DatabaseTransaction,
    id: Uuid,
    actor: Uuid,
) -> Result<Uuid, ApiError> {
    let model = site::Entity::find_by_id(id)
        .one(tx)
        .await?
        .ok_or_else(|| ApiError::NotFound("site not found".into()))?;
    let revision = crate::grpc::static_site_revision(tx, &model).await?;
    record(
        tx,
        &model,
        actor,
        "publish",
        revision,
        targets(tx, id).await?,
    )
    .await
}

pub(super) async fn record_pause(
    tx: &DatabaseTransaction,
    model: &site::Model,
    actor: Uuid,
    prior_targets: Vec<Value>,
) -> Result<Uuid, ApiError> {
    record(tx, model, actor, "pause", None, prior_targets).await
}

async fn record(
    tx: &DatabaseTransaction,
    model: &site::Model,
    actor: Uuid,
    kind: &str,
    revision: Option<String>,
    targets: Vec<Value>,
) -> Result<Uuid, ApiError> {
    let id = Uuid::new_v4();
    tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE static_operation_targets t SET state='superseded' FROM static_site_operations o
         WHERE o.id=t.operation_id AND o.site_id=$1 AND t.state='pending'
         AND (o.kind='publish' OR (o.kind='pause' AND $2))",
        [model.id.into(),(kind == "delete" || revision.is_some()).into()])).await?;
    tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "INSERT INTO static_site_operations(id,site_id,actor_id,domain,kind,desired_revision) VALUES($1,$2,$3,$4,$5,$6)",
        [id.into(),model.id.into(),actor.into(),model.domain.clone().into(),kind.into(),revision.clone().into()])).await?;
    let initial = if kind == "publish" && revision.is_none() {
        "paused"
    } else {
        "pending"
    };
    tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "INSERT INTO static_operation_targets(operation_id,node_id,name,entries,state)
         SELECT $1,node_id,name,entries,$3 FROM jsonb_to_recordset($2::jsonb) t(node_id uuid,name text,entries jsonb)",
        [id.into(),json!(targets).into(),initial.into()])).await?;
    Ok(id)
}

pub(super) async fn delete_site(
    state: &AppState,
    user: &AuthUser,
    id: Uuid,
    expected: Option<&str>,
) -> Result<Uuid, ApiError> {
    let tx = state.db.begin().await?;
    let model = static_site(&tx, user, id).await?;
    lock_scope(&tx, model.user_id).await?;
    crate::config_history::lock_site_change(&tx, id).await?;
    let model = static_site(&tx, user, id).await?;
    // Lock existing drafts in UUID order. An opening workspace must acquire the site's lock.
    tx.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT id FROM static_workspaces WHERE site_id=$1 ORDER BY id FOR UPDATE",[id.into()])).await?;
    let impact = deletion_impact(&tx, id).await?;
    if expected.is_some() && impact["token"].as_str() != expected {
        return Err(ApiError::Conflict("Deletion impact changed. Review the affected versions, drafts and nodes.".into()));
    }
    let targets = impact["targets"].as_array().cloned().unwrap_or_default();
    let nodes = targets
        .iter()
        .filter_map(|n| n["node_id"].as_str()?.parse().ok())
        .collect::<Vec<Uuid>>();
    let op = record(&tx, &model, user.id, "delete", None, targets).await?;
    site::Entity::delete_by_id(id).exec(&tx).await?;
    tx.commit().await?;
    crate::grpc::notify_site_deleted(state, id, &nodes).await;
    Ok(op)
}

/// Only a snapshot assembled after the operation committed can see its pending targets.
pub(crate) async fn snapshot_issued(
    tx: &DatabaseTransaction,
    node: Uuid,
    session: Uuid,
    epoch: Uuid,
    generation: i64,
    hash: &str,
    config: &pingwaf_proto::ManagedSiteConfig,
) -> Result<(), DbErr> {
    let pending=tx.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT 1 FROM static_operation_targets WHERE node_id=$1 AND state='pending' LIMIT 1",[node.into()])).await?;
    if pending.is_none() {
        return Ok(());
    }
    let revisions: serde_json::Map<String, Value> = config
        .sites
        .iter()
        .filter_map(|site| {
            Some((site.site.as_ref()?.id.clone(), json!(site.site_revision)))
        })
        .collect();
    tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE static_operation_targets t SET session_id=$2,epoch=$3,generation=$4,config_hash=$5
         FROM static_site_operations o WHERE o.id=t.operation_id AND t.node_id=$1 AND t.state='pending'
         AND ((o.kind IN ('delete','pause') AND NOT ($6::jsonb ? o.site_id::text)) OR
              (o.kind='publish' AND o.desired_revision=$6::jsonb->>o.site_id::text))",
        [node.into(),session.into(),epoch.into(),generation.into(),hash.into(),Value::Object(revisions).into()])).await?;
    Ok(())
}

/// The registry has verified that the node bound its listeners and applied the full configuration.
pub(crate) async fn snapshot_applied(
    tx: &DatabaseTransaction,
    node: Uuid,
    session: Uuid,
    epoch: Uuid,
    generation: i64,
    report: &pingwaf_proto::ManagedApplyReport,
) -> Result<(), DbErr> {
    let reported: serde_json::Map<String, Value> = report
        .sites
        .iter()
        .map(|s| (s.site_id.clone(), json!(s.site_revision)))
        .collect();
    tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE static_operation_targets t SET state=CASE o.kind WHEN 'delete' THEN 'withdrawn' WHEN 'pause' THEN 'paused' ELSE 'applied' END,observed_at=now()
         FROM static_site_operations o,managed_config_generations g,managed_config_authority a
         WHERE o.id=t.operation_id AND t.node_id=$1 AND t.state='pending' AND t.session_id=$2 AND t.epoch=$3
         AND t.generation=$4 AND t.config_hash=$5 AND g.agent_id=$1 AND g.session_id=$2 AND a.id=1 AND a.epoch=$3
         AND ((o.kind IN ('delete','pause') AND NOT ($6::jsonb ? o.site_id::text)) OR (o.kind='publish' AND o.desired_revision=$6::jsonb->>o.site_id::text))",
        [node.into(),session.into(),epoch.into(),generation.into(),report.applied_config_hash.clone().into(),Value::Object(reported).into()])).await?;
    Ok(())
}

const OPERATION_SELECT:&str="SELECT jsonb_build_object('id',o.id,'site_id',o.site_id,'domain',o.domain,'actor_id',o.actor_id,
 'kind',o.kind,'created_at',o.created_at,'desired_revision',o.desired_revision,'targets',
 coalesce((SELECT jsonb_agg(jsonb_build_object('node_id',t.node_id,'name',t.name,'state',t.state,
 'entries',t.entries,'observed_at',t.observed_at) ORDER BY t.name,t.node_id)
 FROM static_operation_targets t WHERE t.operation_id=o.id),'[]')) data FROM static_site_operations o";

async fn list(
    State(state): State<AppState>,
    user: AuthUser,
    Query(page): Query<Pagination>,
) -> Result<Json<Vec<Value>>, ApiError> {
    require_write(&user)?;
    let p = page.normalise();
    let rows=state.db.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        format!("{OPERATION_SELECT} ORDER BY o.created_at DESC,o.id LIMIT $1 OFFSET $2"),
        [(p.limit() as i64).into(),(p.index().saturating_mul(p.limit()).min(i64::MAX as u64) as i64).into()])).await?;
    let values = rows
        .iter()
        .map(|r| r.try_get("", "data"))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(values))
}

async fn get_operation(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    require_write(&user)?;
    let row = state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            format!("{OPERATION_SELECT} WHERE o.id=$1"),
            [id.into()],
        ))
        .await?
        .ok_or_else(|| ApiError::NotFound("operation not found".into()))?;
    Ok(Json(row.try_get("", "data")?))
}

pub(crate) async fn prune(db: &impl ConnectionTrait) -> Result<(), DbErr> {
    db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "DELETE FROM static_site_operations o WHERE created_at < now()-$1::integer*interval '1 day'
         AND NOT EXISTS(SELECT FROM static_operation_targets t WHERE t.operation_id=o.id AND t.state='pending')",
        [(crate::config_history::VERSION_RETENTION_DAYS as i32).into()])).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm_migration::MigratorTrait;

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database"]
    async fn withdrawal_requires_the_issued_snapshot_and_current_session_postgres()
     {
        let db = sea_orm::Database::connect(
            std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap(),
        )
        .await
        .unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let tx = db.begin().await.unwrap();
        let node = Uuid::new_v4();
        let site = Uuid::new_v4();
        let session = Uuid::new_v4();
        let operation = Uuid::new_v4();
        let epoch: Uuid = tx
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT epoch FROM managed_config_authority WHERE id=1",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "epoch")
            .unwrap();
        tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "INSERT INTO agents(id,hostname,ip_address,registered_at) VALUES($1,'withdrawal-test','127.0.0.1',now())",[node.into()])).await.unwrap();
        tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "INSERT INTO managed_config_generations(agent_id,session_id,generation) VALUES($1,$2,7) ON CONFLICT(agent_id) DO UPDATE SET session_id=EXCLUDED.session_id,generation=7",
            [node.into(),session.into()])).await.unwrap();
        tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "INSERT INTO static_site_operations(id,site_id,domain,actor_id,kind) VALUES($1,$2,'withdraw.test',$3,'delete')",
            [operation.into(),site.into(),Uuid::new_v4().into()])).await.unwrap();
        tx.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "INSERT INTO static_operation_targets(operation_id,node_id,name,entries,state) VALUES($1,$2,'node','[]','pending')",
            [operation.into(),node.into()])).await.unwrap();
        let state = || async {
            tx.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
               "SELECT state FROM static_operation_targets WHERE operation_id=$1",[operation.into()])).await.unwrap().unwrap().try_get::<String>("","state").unwrap()
        };
        let hash = "a".repeat(64);
        let mut report = pingwaf_proto::ManagedApplyReport {
            applied_config_hash: hash.clone(),
            ..Default::default()
        };
        snapshot_applied(&tx, node, session, epoch, 7, &report)
            .await
            .unwrap();
        assert_eq!(state().await, "pending");
        snapshot_issued(
            &tx,
            node,
            session,
            epoch,
            7,
            &hash,
            &Default::default(),
        )
        .await
        .unwrap();
        for (candidate_session, candidate_epoch, generation) in [
            (Uuid::new_v4(), epoch, 7),
            (session, Uuid::new_v4(), 7),
            (session, epoch, 6),
        ] {
            snapshot_applied(
                &tx,
                node,
                candidate_session,
                candidate_epoch,
                generation,
                &report,
            )
            .await
            .unwrap();
            assert_eq!(state().await, "pending");
        }
        report.applied_config_hash = "b".repeat(64);
        snapshot_applied(&tx, node, session, epoch, 7, &report)
            .await
            .unwrap();
        assert_eq!(state().await, "pending");
        report.applied_config_hash = hash;
        report.sites.push(pingwaf_proto::ManagedSiteApplication {
            site_id: site.to_string(),
            ..Default::default()
        });
        snapshot_applied(&tx, node, session, epoch, 7, &report)
            .await
            .unwrap();
        assert_eq!(state().await, "pending");
        report.sites.clear();
        snapshot_applied(&tx, node, session, epoch, 7, &report)
            .await
            .unwrap();
        assert_eq!(state().await, "withdrawn");
        tx.rollback().await.unwrap();
    }
}
