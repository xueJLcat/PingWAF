//! Node exports are private to the requesting editor and bound to an authenticated node session.
use super::{
    common::{load_site, require_write},
    error::ApiError,
    state::AppState,
};
use crate::auth::AuthUser;
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use pingwaf_proto::{
    CommandType, ExportStaticDirectory, ServerCommand, server_command::Payload,
};
use sea_orm::{
    ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, FromQueryResult,
    Statement, TransactionTrait, Value,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

mod transfer;
pub(crate) use transfer::write_chunk;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/static-directory-imports", post(create))
        .route("/static-directory-imports/{id}", get(status).delete(cancel))
}

fn sql(query: &str, values: impl IntoIterator<Item = Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Postgres, query, values)
}

#[derive(Deserialize)]
struct Source {
    agent_id: Uuid,
    directory_id: String,
    tree_digest: String,
    site_id: Option<Uuid>,
}

#[derive(Serialize, FromQueryResult)]
struct Job {
    id: Uuid,
    agent_id: Uuid,
    directory_id: String,
    tree_digest: String,
    site_id: Option<Uuid>,
    state: String,
    source_kind: Option<String>,
    error: Option<String>,
    expires_at: DateTime<Utc>,
    archive_digest: Option<String>,
    archive_size: Option<i32>,
}

pub(crate) async fn cleanup(db: &impl ConnectionTrait) -> Result<(), DbErr> {
    db.execute_unprepared(
        "DELETE FROM static_directory_imports WHERE expires_at<=now()",
    )
    .await?;
    db.execute_unprepared("WITH interrupted AS (
        UPDATE static_directory_imports i SET state='failed', error='node_transfer_interrupted'
        WHERE state IN ('queued','reading','validating') AND (progressed_at<now()-interval '3 minutes'
          OR NOT EXISTS(SELECT FROM managed_config_generations g WHERE g.agent_id=i.agent_id AND g.session_id=i.session_id))
        RETURNING id) DELETE FROM static_directory_import_chunks WHERE job_id IN (SELECT id FROM interrupted)").await?;
    Ok(())
}

async fn view(
    db: &impl ConnectionTrait,
    id: Uuid,
    owner: Uuid,
) -> Result<Job, ApiError> {
    let row = db.query_one_raw(sql("SELECT id,agent_id,directory_id,tree_digest,site_id,state,source_kind,error,
        expires_at,archive_digest,archive_size FROM static_directory_imports WHERE id=$1 AND owner_id=$2 AND expires_at>now()",
        [id.into(), owner.into()])).await?.ok_or_else(|| ApiError::NotFound("directory import not found".into()))?;
    Ok(Job::from_query_result(&row, "")?)
}

async fn check_site_source(
    db: &impl ConnectionTrait,
    current: &AuthUser,
    site: Uuid,
    directory: &str,
    digest: &str,
) -> Result<(), ApiError> {
    let site = load_site(db, site, current, true).await?;
    if !site.site_handler.as_ref().is_some_and(|h| {
        h["kind"] == "static"
            && h["directory_id"] == directory
            && h["digest"] == digest
    }) {
        return Err(ApiError::Conflict(
            "site directory baseline has changed".into(),
        ));
    }
    Ok(())
}

async fn create(
    State(state): State<AppState>,
    current: AuthUser,
    Json(source): Json<Source>,
) -> Result<(StatusCode, Json<Job>), ApiError> {
    require_write(&current)?;
    if source.directory_id.is_empty()
        || source.directory_id.len() > 64
        || !source
            .directory_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || source.tree_digest.len() != 64
        || !source
            .tree_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApiError::BadRequest(
            "invalid directory identifier or tree digest".into(),
        ));
    }
    super::agents::load_agent(&state, source.agent_id, &current).await?;
    let tx = state.db.begin().await?;
    tx.execute_unprepared("SELECT pg_advisory_xact_lock(hashtext('static_directory_import_capacity'))").await?;
    cleanup(&tx).await?;
    let session = crate::grpc::current_session(&tx, source.agent_id)
        .await?
        .ok_or_else(|| {
            ApiError::Conflict("node has no registered managed session".into())
        })?;
    let inventory = state
        .agents
        .session_ingress(source.agent_id, session)
        .await
        .filter(|report| report.supports_directory_import)
        .ok_or_else(|| {
            ApiError::Conflict(
                "node offline or directory export unsupported".into(),
            )
        })?;
    let mut retained = false;
    if let Some(site) = source.site_id {
        check_site_source(
            &tx,
            &current,
            site,
            &source.directory_id,
            &source.tree_digest,
        )
        .await?;
        if tx.query_one_raw(sql("SELECT 1 FROM panel_site_listeners WHERE agent_id=$1 AND site_id=$2 LIMIT 1",
            [source.agent_id.into(), site.into()])).await?.is_none() {
            return Err(ApiError::Conflict("node does not serve the source site".into()));
        }
        retained = inventory
            .prepared_directories
            .contains(&format!("{site}/{}", source.tree_digest));
    }
    if !retained
        && inventory.static_directories.get(&source.directory_id)
            != Some(&source.tree_digest)
    {
        return Err(ApiError::Conflict(
            "source is unreadable or its digest differs".into(),
        ));
    }
    let id = Uuid::new_v4();
    let result = tx.execute_raw(sql("INSERT INTO static_directory_imports(id,owner_id,agent_id,session_id,site_id,directory_id,tree_digest)
        SELECT $1,$2,$3,$4,$5,$6,$7 WHERE
          (SELECT count(*) FROM static_directory_imports WHERE state NOT IN ('failed','cancelled'))<8
          AND (SELECT count(*) FROM static_directory_imports WHERE owner_id=$2 AND state NOT IN ('failed','cancelled'))<4
          AND NOT EXISTS(SELECT FROM static_directory_imports WHERE agent_id=$3 AND state IN ('queued','reading','validating'))",
        [id.into(), current.id.into(), source.agent_id.into(), session.into(), source.site_id.into(),
         source.directory_id.clone().into(), source.tree_digest.clone().into()])).await?;
    if result.rows_affected() != 1 {
        return Err(ApiError::TooManyRequests(
            "directory import capacity reached".into(),
        ));
    }
    tx.commit().await?;
    let command = ServerCommand {
        command_id: id.to_string(),
        issued_at: None,
        r#type: CommandType::CommandExportStaticDirectory as i32,
        payload: Some(Payload::ExportStaticDirectory(ExportStaticDirectory {
            directory_id: source.directory_id,
            tree_digest: source.tree_digest,
            site_id: source.site_id.map(|v| v.to_string()).unwrap_or_default(),
            session_id: session.to_string(),
        })),
    };
    if !state
        .agents
        .send_command_now(&source.agent_id, command)
        .await
    {
        state.db.execute_raw(sql("UPDATE static_directory_imports SET state='failed',error='node_disconnected' WHERE id=$1 AND state='queued'",[id.into()])).await?;
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(view(&state.db, id, current.id).await?),
    ))
}

async fn status(
    State(state): State<AppState>,
    current: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Job>, ApiError> {
    require_write(&current)?;
    cleanup(&state.db).await?;
    Ok(Json(view(&state.db, id, current.id).await?))
}

async fn cancel(
    State(state): State<AppState>,
    current: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_write(&current)?;
    let tx = state.db.begin().await?;
    if tx.execute_raw(sql("UPDATE static_directory_imports SET state='cancelled',archive=NULL,archive_digest=NULL,error=NULL
        WHERE id=$1 AND owner_id=$2 AND expires_at>now()", [id.into(),current.id.into()])).await?.rows_affected()==0 {
        return Err(ApiError::NotFound("directory import not found".into()));
    }
    tx.execute_raw(sql(
        "DELETE FROM static_directory_import_chunks WHERE job_id=$1",
        [id.into()],
    ))
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) struct ImportContent {
    pub archive: Vec<u8>,
    pub digest: String,
    pub tree_digest: String,
    pub directory_id: String,
    pub agent_id: Uuid,
    pub source_kind: String,
}

pub(crate) async fn consume(
    tx: &DatabaseTransaction,
    current: &AuthUser,
    id: Uuid,
    site: Option<Uuid>,
    confirm_current_source: bool,
) -> Result<ImportContent, ApiError> {
    require_write(current)?;
    let row = tx.query_one_raw(sql("DELETE FROM static_directory_imports WHERE id=$1 AND owner_id=$2
        AND site_id IS NOT DISTINCT FROM $3 AND state='ready' AND expires_at>now()
        RETURNING archive,archive_digest,tree_digest,directory_id,agent_id,source_kind",
        [id.into(),current.id.into(),site.into()])).await?.ok_or_else(||ApiError::NotFound("ready directory import not found".into()))?;
    let content = ImportContent {
        archive: row.try_get("", "archive")?,
        digest: row.try_get("", "archive_digest")?,
        tree_digest: row.try_get("", "tree_digest")?,
        directory_id: row.try_get("", "directory_id")?,
        agent_id: row.try_get("", "agent_id")?,
        source_kind: row.try_get("", "source_kind")?,
    };
    if content.source_kind == "current_source" && !confirm_current_source {
        return Err(ApiError::Conflict("confirm the currently scanned source before creating an editable baseline".into()));
    }
    if let Some(site) = site {
        check_site_source(
            tx,
            current,
            site,
            &content.directory_id,
            &content.tree_digest,
        )
        .await?;
    }
    Ok(content)
}
