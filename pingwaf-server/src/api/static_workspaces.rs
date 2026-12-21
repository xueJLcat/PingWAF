//! Private, revisioned file edits. Only a publication can change served content.
mod publish;
mod rebase;
#[cfg(test)]
mod tests;
mod tree;
mod uploads;

use super::state::AppState;
use super::{
    common::{load_site_read, require_write},
    error::ApiError,
};
use crate::auth::AuthUser;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use chrono::{DateTime, Utc};
use sea_orm::{
    ConnectionTrait, DatabaseTransaction, DbBackend, QueryResult, Statement,
    TransactionTrait, Value as SqlValue,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::{Semaphore, SemaphorePermit};
use tree::{Entry, Tree};
use uuid::Uuid;

const CHUNK: usize = 96 * 1024;
static WORKERS: Semaphore = Semaphore::const_new(2);
fn worker() -> Result<SemaphorePermit<'static>, ApiError> {
    WORKERS.try_acquire().map_err(|_| {
        ApiError::TooManyRequests("static content workers are busy".into())
    })
}
fn sql<const N: usize>(
    query: impl Into<String>,
    args: [SqlValue; N],
) -> Statement {
    Statement::from_sql_and_values(DbBackend::Postgres, query, args)
}
fn sha(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes.as_ref()))
}
fn bad(s: impl std::fmt::Display) -> ApiError {
    ApiError::bad_request(s)
}
fn conflict(s: &str) -> ApiError {
    ApiError::Conflict(s.into())
}
fn missing(s: &str) -> ApiError {
    ApiError::NotFound(s.into())
}
fn stale() -> ApiError {
    ApiError::PreconditionFailed(
        "workspace revision changed; refresh the workspace".into(),
    )
}
fn revision(h: &HeaderMap) -> Result<i64, ApiError> {
    h.get("if-match")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim_matches('"').parse().ok())
        .filter(|&n| n > 0)
        .ok_or_else(|| bad("If-Match must specify a workspace revision"))
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/static-workspaces", get(list).post(create))
        .route(
            "/static-workspaces/{id}",
            get(show).put(metadata).delete(discard),
        )
        .route(
            "/static-workspaces/{id}/rebase",
            get(rebase::details).post(rebase::apply),
        )
        .route("/static-workspaces/{id}/entries", get(entries))
        .route(
            "/static-workspaces/{id}/file",
            get(file)
                .delete(delete_entry)
                .put(put_file)
                .layer(DefaultBodyLimit::max(CHUNK)),
        )
        .route("/static-workspaces/{id}/directories", post(directory))
        .route("/static-workspaces/{id}/moves", post(move_entry))
        .route("/static-workspaces/{id}/uploads", post(uploads::start))
        .route(
            "/static-workspaces/{id}/uploads/{upload}",
            put(uploads::chunk)
                .delete(uploads::cancel)
                .layer(DefaultBodyLimit::max(CHUNK)),
        )
        .route(
            "/static-workspaces/{id}/uploads/{upload}/complete",
            post(uploads::complete),
        )
        .route(
            "/static-workspaces/{id}/preview-session",
            post(publish::preview),
        )
        .route(
            "/workspace-preview/{id}/{ticket}/{*path}",
            get(publish::asset),
        )
        .route("/static-workspaces/{id}/publish", post(publish::commit))
        .route(
            "/sites/{id}/static-versions/{digest}/entries",
            get(version_entries),
        )
        .route(
            "/sites/{id}/static-versions/{digest}/file",
            get(version_file),
        )
        .route(
            "/sites/{id}/static-versions/{digest}/archive",
            get(version_archive),
        )
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(super) struct Workspace {
    id: Uuid,
    site_id: Option<Uuid>,
    source: String,
    source_digest: Option<String>,
    source_info: Option<Value>,
    site: Option<Value>,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}
const COLUMNS: &str = "id,site_id,source,source_digest,source_info,site,revision,created_at,updated_at,expires_at";
fn workspace(row: QueryResult) -> Result<Workspace, ApiError> {
    Ok(Workspace {
        id: row.try_get("", "id")?,
        site_id: row.try_get("", "site_id")?,
        source: row.try_get("", "source")?,
        source_digest: row.try_get("", "source_digest")?,
        source_info: row.try_get("", "source_info")?,
        site: row.try_get("", "site")?,
        revision: row.try_get("", "revision")?,
        created_at: row.try_get("", "created_at")?,
        updated_at: row.try_get("", "updated_at")?,
        expires_at: row.try_get("", "expires_at")?,
    })
}
async fn owned(
    db: &impl ConnectionTrait,
    id: Uuid,
    user: &AuthUser,
    lock: bool,
) -> Result<Workspace, ApiError> {
    require_write(user)?;
    let suffix = if lock { " FOR UPDATE" } else { "" };
    let row=db.query_one_raw(sql(format!("SELECT {COLUMNS} FROM static_workspaces WHERE id=$1 AND owner_id=$2 AND expires_at>clock_timestamp(){suffix}"),[id.into(),user.id.into()])).await?
        .ok_or_else(||missing("workspace not found"))?;
    workspace(row)
}
async fn locked(
    tx: &DatabaseTransaction,
    id: Uuid,
    user: &AuthUser,
    expected: i64,
) -> Result<Workspace, ApiError> {
    // Match the lock order used by the delete confirmation: site, then draft.
    if let Some(site) = owned(tx, id, user, false).await?.site_id {
        tx.query_one_raw(sql(
            "SELECT id FROM sites WHERE id=$1 FOR KEY SHARE",
            [site.into()],
        ))
        .await?;
    }
    let w = owned(tx, id, user, true).await?;
    if w.revision != expected {
        return Err(stale());
    }
    Ok(w)
}
async fn touch(
    tx: &DatabaseTransaction,
    id: Uuid,
) -> Result<Workspace, ApiError> {
    tx.execute_raw(sql(
        "DELETE FROM static_workspace_uploads WHERE workspace_id=$1",
        [id.into()],
    ))
    .await?;
    workspace(tx.query_one_raw(sql(format!("UPDATE static_workspaces SET revision=revision+1,updated_at=now(),expires_at=now()+interval '24 hours',preview_hash=NULL,preview_until=NULL,preview_token=NULL,preview_archive=NULL WHERE id=$1 RETURNING {COLUMNS}"),[id.into()])).await?.ok_or_else(||missing("workspace not found"))?)
}
async fn list(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<Vec<Workspace>>, ApiError> {
    require_write(&user)?;
    let rows=state.db.query_all_raw(sql(format!("SELECT {COLUMNS} FROM static_workspaces WHERE owner_id=$1 AND expires_at>now() ORDER BY updated_at DESC,id"),[user.id.into()])).await?;
    Ok(Json(
        rows.into_iter().map(workspace).collect::<Result<_, _>>()?,
    ))
}
async fn show(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Workspace>, ApiError> {
    Ok(Json(owned(&state.db, id, &user, false).await?))
}

#[derive(Deserialize, Default)]
struct Create {
    site_id: Option<Uuid>,
    source_digest: Option<String>,
    upload_id: Option<Uuid>,
    import_id: Option<Uuid>,
    #[serde(default)]
    confirm_current_source: bool,
    site: Option<Value>,
}
fn check_site_fields(site: &Option<Value>) -> Result<(), ApiError> {
    if let Some(value) = site {
        let obj = value
            .as_object()
            .ok_or_else(|| bad("site metadata must be an object"))?;
        const ALLOWED: &[&str] = &[
            "name",
            "domain",
            "alternate_domains",
            "ingress_port",
            "ingress_protocol",
            "additional_ingresses",
            "ingress_agent_ids",
            "certificate_id",
            "status",
            "plan",
            "downstream_timeout_secs",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str()))
            || value.to_string().len() > 32768
        {
            return Err(bad("invalid site metadata"));
        }
    }
    Ok(())
}
async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    Json(input): Json<Create>,
) -> Result<Json<Workspace>, ApiError> {
    require_write(&user)?;
    check_site_fields(&input.site)?;
    if input.site.is_some() && input.site_id.is_some() {
        return Err(bad(
            "new-site metadata is only valid before the site is created",
        ));
    }
    if [
        input.source_digest.is_some(),
        input.import_id.is_some(),
        input.upload_id.is_some(),
    ]
    .into_iter()
    .filter(|v| *v)
    .count()
        > 1
    {
        return Err(bad("select one workspace source"));
    }
    let tx = state.db.begin().await?;
    // Admission reserves one of sixteen bounded slots across the deployment.
    // Each has at most one source, one overlay, one preview and one unfinished file.
    tx.query_one_raw(sql("SELECT pg_advisory_xact_lock(hashtextextended('static-workspace-admission',0))",[])).await?;
    let counts=tx.query_one_raw(sql(
        "SELECT count(*) FILTER(WHERE owner_id=$1) AS personal,count(*) AS total FROM static_workspaces WHERE expires_at>now()",
        [user.id.into()])).await?.unwrap();
    if counts.try_get::<i64>("", "personal")? >= 4 {
        return Err(conflict("discard a workspace before opening another"));
    }
    if counts.try_get::<i64>("", "total")? >= 16 {
        return Err(ApiError::TooManyRequests(
            "static workspace capacity reached".into(),
        ));
    }
    let mut handler = None;
    if let Some(id) = input.site_id {
        tx.query_one_raw(sql(
            "SELECT id FROM sites WHERE id=$1 FOR KEY SHARE",
            [id.into()],
        ))
        .await?;
        let site = load_site_read(&tx, id, &user).await?;
        handler = site.site_handler;
        if !matches!(
            handler.as_ref().and_then(|v| v["kind"].as_str()),
            Some("static" | "zip")
        ) {
            return Err(bad("select a static site"));
        }
    }
    let mut bytes = None;
    let mut info = None;
    let (source, digest) = if let Some(id) = input.import_id {
        let value = super::static_directory_imports::consume(
            &tx,
            &user,
            id,
            input.site_id,
            input.confirm_current_source,
        )
        .await?;
        info = Some(
            json!({"directory_id":value.directory_id,"agent_id":value.agent_id,"tree_digest":value.tree_digest,"source_kind":value.source_kind}),
        );
        bytes = Some(value.archive);
        ("directory", Some(value.digest))
    } else if let Some(id) = input.upload_id {
        let row=tx.query_one_raw(sql("DELETE FROM static_drafts WHERE id=$1 AND owner_id=$2 AND expires_at>now() RETURNING archive,digest",[id.into(),user.id.into()])).await?.ok_or_else(||missing("upload not found"))?;
        bytes = Some(row.try_get::<Vec<u8>>("", "archive")?);
        ("upload", Some(row.try_get::<String>("", "digest")?))
    } else if let Some(id) = input.site_id {
        let digest = input
            .source_digest
            .or_else(|| {
                handler
                    .as_ref()
                    .filter(|v| v["kind"] == "zip")
                    .and_then(|v| v["digest"].as_str().map(str::to_owned))
            })
            .ok_or_else(|| {
                conflict(
                    "import the registered directory before editing its files",
                )
            })?;
        if tx
            .query_one_raw(sql(
                "SELECT 1 FROM static_releases WHERE site_id=$1 AND digest=$2",
                [id.into(), digest.clone().into()],
            ))
            .await?
            .is_none()
        {
            return Err(missing("site version not found"));
        }
        ("zip", Some(digest))
    } else {
        if input.source_digest.is_some() {
            return Err(bad("a historical version requires a site"));
        }
        ("empty", None)
    };
    let token = match input.site_id {
        Some(id) => super::static_operations::site_token(&tx, id).await?,
        None => super::static_operations::scope_token(&tx, user.id).await?,
    };
    let id = Uuid::new_v4();
    let row=tx.query_one_raw(sql(format!("INSERT INTO static_workspaces(id,owner_id,site_id,source,source_digest,source_info,source_archive,base_handler,site,base_token) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING {COLUMNS}"),
        [id.into(),user.id.into(),input.site_id.into(),source.into(),digest.into(),info.into(),bytes.into(),handler.into(),input.site.into(),token.into()])).await?.unwrap();
    tx.commit().await?;
    Ok(Json(workspace(row)?))
}
#[derive(Deserialize)]
struct Metadata {
    site: Value,
}
async fn metadata(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(p): Json<Metadata>,
) -> Result<Json<Workspace>, ApiError> {
    let tx = s.db.begin().await?;
    let w = locked(&tx, id, &u, revision(&h)?).await?;
    if w.site_id.is_some() {
        return Err(bad("metadata only applies to a new site"));
    }
    check_site_fields(&Some(p.site.clone()))?;
    tx.execute_raw(sql(
        "UPDATE static_workspaces SET site=$2 WHERE id=$1",
        [id.into(), p.site.into()],
    ))
    .await?;
    let result = touch(&tx, id).await?;
    tx.commit().await?;
    Ok(Json(result))
}
async fn discard(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    h: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let tx = s.db.begin().await?;
    locked(&tx, id, &u, revision(&h)?).await?;
    tx.execute_raw(sql(
        "DELETE FROM static_workspaces WHERE id=$1",
        [id.into()],
    ))
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn archive(
    db: &impl ConnectionTrait,
    id: Uuid,
    digest: &str,
) -> Result<Vec<u8>, ApiError> {
    let row=db.query_one_raw(sql("SELECT archive FROM static_releases WHERE site_id=$1 AND digest=$2",[id.into(),digest.into()])).await?.ok_or_else(||missing("site version not found"))?;
    let bytes: Vec<u8> = row.try_get("", "archive")?;
    if sha(&bytes) != digest {
        return Err(conflict(
            "stored static release does not match its digest; restore a verified archive",
        ));
    }
    Ok(bytes)
}
async fn trees(
    tx: &DatabaseTransaction,
    w: &Workspace,
) -> Result<(Tree, Tree), ApiError> {
    let bytes = match (&*w.source, w.site_id, w.source_digest.as_deref()) {
        ("empty", _, _) => None,
        ("zip", Some(id), Some(digest)) => Some(archive(tx, id, digest).await?),
        _ => tx
            .query_one_raw(sql(
                "SELECT source_archive FROM static_workspaces WHERE id=$1",
                [w.id.into()],
            ))
            .await?
            .ok_or_else(|| missing("workspace not found"))?
            .try_get("", "source_archive")?,
    };
    let base = tokio::task::spawn_blocking(move || {
        bytes
            .map(|b| tree::decode(&b))
            .transpose()
            .map(Option::unwrap_or_default)
    })
    .await
    .map_err(ApiError::internal)??;
    let mut tree = base.clone();
    let rows = tx.query_all_raw(sql(
        "SELECT path,kind,source_path,body FROM static_workspace_entries WHERE workspace_id=$1",
        [w.id.into()],
    )).await?;
    for row in rows {
        let path: String = row.try_get("", "path")?;
        let kind: String = row.try_get("", "kind")?;
        if kind == "deleted" {
            tree.remove(&path);
            continue;
        }
        let source: Option<String> = row.try_get("", "source_path")?;
        let stored: Option<Vec<u8>> = row.try_get("", "body")?;
        let body = if kind == "directory" {
            None
        } else if let Some(content) = stored {
            Some(Arc::from(content))
        } else {
            let original = source
                .as_ref()
                .and_then(|key| base.get(key))
                .and_then(|e| e.body.clone())
                .ok_or_else(|| {
                    ApiError::internal(
                        "missing original content for workspace entry",
                    )
                })?;
            Some(original)
        };
        tree.insert(path, Entry { body, source });
    }
    Ok((base, tree))
}

async fn save(
    tx: &DatabaseTransaction,
    id: Uuid,
    base: &Tree,
    before: &Tree,
    after: &Tree,
) -> Result<Workspace, ApiError> {
    let changed = before
        .keys()
        .chain(after.keys())
        .collect::<std::collections::BTreeSet<_>>();
    for path in changed {
        let entry = after.get(path);
        if before.get(path) == entry {
            continue;
        }
        if base.get(path) == entry {
            tx.execute_raw(sql("DELETE FROM static_workspace_entries WHERE workspace_id=$1 AND path=$2",[id.into(),path.as_str().into()])).await?;
            continue;
        }
        let source = entry.and_then(|e| e.source.clone());
        let body = entry
            .and_then(|e| e.body.as_ref())
            .filter(|body| {
                source
                    .as_ref()
                    .and_then(|s| base.get(s))
                    .and_then(|e| e.body.as_ref())
                    != Some(*body)
            })
            .map(|b| b.to_vec());
        let kind = match entry {
            None => "deleted",
            Some(e) if e.body.is_some() => "file",
            _ => "directory",
        };
        tx.execute_raw(sql("INSERT INTO static_workspace_entries(workspace_id,path,kind,source_path,body) VALUES($1,$2,$3,$4,$5) ON CONFLICT(workspace_id,path) DO UPDATE SET kind=excluded.kind,source_path=excluded.source_path,body=excluded.body",
            [id.into(),path.as_str().into(),kind.into(),source.into(),body.into()])).await?;
    }
    touch(tx, id).await
}
async fn edit<F>(
    s: &AppState,
    u: &AuthUser,
    id: Uuid,
    rev: i64,
    f: F,
) -> Result<Json<Workspace>, ApiError>
where
    F: FnOnce(&mut Tree) -> Result<(), ApiError> + Send,
{
    let _permit = worker()?;
    let tx = s.db.begin().await?;
    let w = locked(&tx, id, u, rev).await?;
    let (base, before) = trees(&tx, &w).await?;
    let mut after = before.clone();
    f(&mut after)?;
    let result = save(&tx, id, &base, &before, &after).await?;
    tx.commit().await?;
    Ok(Json(result))
}

#[derive(Deserialize)]
struct FileQuery {
    path: String,
    mode: Option<String>,
    #[serde(default)]
    recursive: bool,
}
#[derive(Deserialize)]
struct Directory {
    path: String,
}
#[derive(Deserialize)]
struct Move {
    from: String,
    to: String,
}
async fn directory(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(p): Json<Directory>,
) -> Result<Json<Workspace>, ApiError> {
    edit(&s, &u, id, revision(&h)?, |t| tree::mkdir(t, &p.path)).await
}
async fn move_entry(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(p): Json<Move>,
) -> Result<Json<Workspace>, ApiError> {
    edit(&s, &u, id, revision(&h)?, |t| {
        tree::move_entry(t, &p.from, &p.to)
    })
    .await
}
async fn delete_entry(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    Query(q): Query<FileQuery>,
    h: HeaderMap,
) -> Result<Json<Workspace>, ApiError> {
    edit(&s, &u, id, revision(&h)?, |t| {
        tree::remove(t, &q.path, q.recursive)
    })
    .await
}
async fn put_file(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    Query(q): Query<FileQuery>,
    h: HeaderMap,
    data: Bytes,
) -> Result<Json<Workspace>, ApiError> {
    edit(&s, &u, id, revision(&h)?, |t| {
        tree::put(t, &q.path, q.mode.as_deref().unwrap_or(""), data.to_vec())
    })
    .await
}
async fn read_tree(
    s: &AppState,
    u: &AuthUser,
    id: Uuid,
) -> Result<(Workspace, Tree, Tree), ApiError> {
    let tx =
        s.db.begin_with_config(
            Some(sea_orm::IsolationLevel::RepeatableRead),
            Some(sea_orm::AccessMode::ReadOnly),
        )
        .await?;
    let w = owned(&tx, id, u, false).await?;
    let (base, tree) = trees(&tx, &w).await?;
    tx.commit().await?;
    Ok((w, base, tree))
}
async fn entries(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let _p = worker()?;
    let (w, base, t) = read_tree(&s, &u, id).await?;
    Ok(Json(tree::listing(&base, &t, w.revision)))
}
fn attachment(bytes: Vec<u8>) -> Response {
    (
        [
            ("content-type", "application/octet-stream"),
            ("content-disposition", "attachment"),
            ("cache-control", "private, no-store"),
            ("x-content-type-options", "nosniff"),
        ],
        bytes,
    )
        .into_response()
}
fn file_bytes(t: &Tree, p: &str) -> Result<Vec<u8>, ApiError> {
    tree::path(p)?;
    t.get(p)
        .and_then(|e| e.body.as_ref())
        .map(|b| b.to_vec())
        .ok_or_else(|| missing("file not found"))
}
async fn file(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    Query(q): Query<FileQuery>,
    h: HeaderMap,
) -> Result<Response, ApiError> {
    let _p = worker()?;
    let (workspace, _, t) = read_tree(&s, &u, id).await?;
    // The file and revision must come from the same repeatable-read snapshot.
    // Older clients without a condition still read the current workspace.
    if h.contains_key("if-match") && revision(&h)? != workspace.revision {
        return Err(stale());
    }
    Ok(attachment(file_bytes(&t, &q.path)?))
}
async fn version_bytes(
    s: &AppState,
    u: &AuthUser,
    id: Uuid,
    digest: &str,
) -> Result<Vec<u8>, ApiError> {
    require_write(u)?;
    load_site_read(&s.db, id, u).await?;
    archive(&s.db, id, digest).await
}
async fn version_tree(
    s: &AppState,
    u: &AuthUser,
    id: Uuid,
    digest: &str,
) -> Result<Tree, ApiError> {
    let b = version_bytes(s, u, id, digest).await?;
    tokio::task::spawn_blocking(move || tree::decode(&b))
        .await
        .map_err(ApiError::internal)?
}
async fn version_file(
    State(s): State<AppState>,
    u: AuthUser,
    Path((id, d)): Path<(Uuid, String)>,
    Query(q): Query<FileQuery>,
) -> Result<Response, ApiError> {
    let _p = worker()?;
    Ok(attachment(file_bytes(
        &version_tree(&s, &u, id, &d).await?,
        &q.path,
    )?))
}
async fn version_entries(
    State(s): State<AppState>,
    u: AuthUser,
    Path((id, d)): Path<(Uuid, String)>,
) -> Result<Json<Value>, ApiError> {
    let _p = worker()?;
    let t = version_tree(&s, &u, id, &d).await?;
    Ok(Json(tree::listing(&t, &t, 0)))
}
async fn version_archive(
    State(s): State<AppState>,
    u: AuthUser,
    Path((id, d)): Path<(Uuid, String)>,
) -> Result<Response, ApiError> {
    let _p = worker()?;
    Ok(attachment(version_bytes(&s, &u, id, &d).await?))
}

pub(super) async fn store_release(
    tx: &DatabaseTransaction,
    id: Uuid,
    digest: &str,
    bytes: &[u8],
) -> Result<(), ApiError> {
    tx.execute_raw(sql("INSERT INTO static_releases(site_id,digest,archive) VALUES($1,$2,$3) ON CONFLICT(site_id,digest) DO NOTHING",[id.into(),digest.into(),bytes.to_vec().into()])).await?;
    Ok(())
}

pub(crate) async fn cleanup(
    db: &impl ConnectionTrait,
) -> Result<(), sea_orm::DbErr> {
    db.execute_unprepared("DELETE FROM static_workspaces WHERE id IN (SELECT id FROM static_workspaces WHERE expires_at<=now() FOR UPDATE SKIP LOCKED)").await?;
    db.execute_unprepared("UPDATE static_workspaces SET preview_hash=NULL,preview_token=NULL,preview_until=NULL,preview_archive=NULL WHERE preview_until<=now()").await?;
    db.execute_unprepared("DELETE FROM static_workspace_publications WHERE created_at<now()-interval '30 days'").await?;
    Ok(())
}
