//! Per-site path exceptions: request paths that skip selected protection
//! layers (WAF, bot protection, access rules, ...).
//!
//! Path exceptions are available in every WAF mode. They are an explicit
//! operator decision, like Cloudflare's path bypass: a matching request still
//! enters the access log, while the named layers are skipped. The data plane
//! honours the same rule regardless of the site's observation mode, so a
//! block-mode site does not silently ignore an exception an operator saved.
//! the site returns to `block`.

use axum::extract::{Path, State};
use axum::routing::get;
use axum::Json;
use axum::Router;
use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::capabilities;
use crate::api::common::{load_site_read, load_site_write, parse_uuid};
use crate::api::error::ApiError;
use crate::api::sites::finish_site_change;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::models::path_exceptions;

/// Per-site cap: small by nature, and the whole list ships in every bundle.
pub const MAX_PATH_EXCEPTIONS: usize = 64;
pub const MAX_PATH_LEN: usize = 512;
pub const MAX_NOTE_LEN: usize = 200;

/// Layer tokens the data plane understands. `*` means every layer.
pub const SKIP_LAYERS: [&str; 9] = [
    "*",
    "waf",
    "bot",
    "access",
    "basic_auth",
    "mtls",
    "ai_bot",
    "rate_limit",
    "challenge",
];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/sites/{site_id}/path-exceptions",
            get(list_exceptions).post(create_exception),
        )
        .route(
            "/sites/{site_id}/path-exceptions/{id}",
            get(show_exception)
                .put(update_exception)
                .delete(delete_exception),
        )
}

#[derive(Debug, Deserialize)]
pub struct PathExceptionRequest {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub match_type: Option<String>,
    #[serde(default)]
    pub skip_layers: Option<Vec<String>>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub log_hits: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct PathExceptionView {
    pub id: Uuid,
    pub site_id: Uuid,
    pub path: String,
    pub match_type: String,
    pub skip_layers: Vec<String>,
    pub note: Option<String>,
    pub log_hits: bool,
    pub enabled: bool,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

impl From<path_exceptions::Model> for PathExceptionView {
    fn from(model: path_exceptions::Model) -> Self {
        Self {
            id: model.id,
            site_id: model.site_id,
            path: model.path,
            match_type: model.match_type,
            skip_layers: model.skip_layers,
            note: model.note,
            log_hits: model.log_hits,
            enabled: model.enabled,
            created_at: model.created_at,
            updated_at: model.updated_at,
        }
    }
}

/// Validates and normalises the match type (`prefix` is the default).
pub(crate) fn validate_match_type(
    raw: Option<&str>,
) -> Result<String, ApiError> {
    let value = raw
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("prefix");
    match value {
        "prefix" | "exact" | "wildcard" | "regex" => Ok(value.to_string()),
        other => Err(ApiError::BadRequest(format!(
            "unknown match_type '{other}'; expected one of prefix, exact, wildcard, regex"
        ))),
    }
}

/// Compiles a path pattern with the same automaton budget the WAF expression
/// engine uses (`pingwaf-waf/src/rules/expression.rs`), so a pathological
/// pattern is refused at save time instead of being dropped — or pinning
/// memory — on the data plane.
pub(crate) fn validate_regex(pattern: &str) -> Result<(), ApiError> {
    const MAX_REGEX_SIZE: usize = 4 * 1024 * 1024;
    regex::RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .map(|_| ())
        .map_err(|err| {
            ApiError::BadRequest(format!("invalid regex '{pattern}': {err}"))
        })
}

/// A path must be a request path: leading `/`, no whitespace or control
/// characters, and `wildcard` only supports a single trailing `*`.
///
/// `regex` is the exception: `^/api` does not start with `/` and `*`/`?` are
/// operators there, so only the shared limits (length, no whitespace/control
/// characters) apply in addition to a compile check.
pub(crate) fn validate_path(
    raw: &str,
    match_type: &str,
) -> Result<String, ApiError> {
    let path = raw.trim();
    if path.is_empty() {
        return Err(ApiError::BadRequest("path must not be empty".to_string()));
    }
    if match_type == "regex" {
        if path.len() > MAX_PATH_LEN {
            return Err(ApiError::BadRequest(format!(
                "invalid path: at most {MAX_PATH_LEN} characters"
            )));
        }
        if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ApiError::BadRequest(format!(
                "invalid regex '{path}': whitespace and control characters are not allowed"
            )));
        }
        validate_regex(path)?;
        return Ok(path.to_string());
    }
    if !path.starts_with('/') {
        return Err(ApiError::BadRequest(format!(
            "invalid path '{path}': must start with '/'"
        )));
    }
    if path.len() > MAX_PATH_LEN {
        return Err(ApiError::BadRequest(format!(
            "invalid path: at most {MAX_PATH_LEN} characters"
        )));
    }
    if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ApiError::BadRequest(format!(
            "invalid path '{path}': whitespace and control characters are not allowed"
        )));
    }
    if match_type == "wildcard" {
        if !path.ends_with('*') || path.matches('*').count() != 1 {
            return Err(ApiError::BadRequest(format!(
                "invalid wildcard path '{path}': 'wildcard' only supports one trailing '*'"
            )));
        }
        if path == "*" {
            return Err(ApiError::BadRequest(
                "use path '/' with match_type prefix instead of '*'"
                    .to_string(),
            ));
        }
    } else if path.contains('*') {
        return Err(ApiError::BadRequest(format!(
            "invalid path '{path}': '*' is only allowed with match_type 'wildcard'"
        )));
    }
    Ok(path.to_string())
}

/// Validates an optional access-restriction path scope.
///
/// An empty path means "the whole site" and normalises `match_type` to the
/// `prefix` default. A non-empty path reuses the path-exception rules
/// verbatim, including the regex budget.
pub(crate) fn validate_optional_path(
    path: &str,
    match_type: Option<&str>,
) -> Result<(String, String), ApiError> {
    let match_type = validate_match_type(match_type)?;
    let path = path.trim();
    if path.is_empty() {
        return Ok((String::new(), "prefix".to_string()));
    }
    Ok((validate_path(path, &match_type)?, match_type))
}

/// `*` collapses the list; unknown tokens are rejected rather than ignored.
pub(crate) fn validate_skip_layers(
    raw: &[String],
) -> Result<Vec<String>, ApiError> {
    if raw.is_empty() {
        return Err(ApiError::BadRequest(
            "skip_layers must not be empty; use [\"*\"] to skip every layer"
                .to_string(),
        ));
    }
    let mut layers = Vec::with_capacity(raw.len());
    for layer in raw {
        let layer = layer.trim();
        if layer.is_empty() {
            continue;
        }
        if !SKIP_LAYERS.contains(&layer) {
            return Err(ApiError::BadRequest(format!(
                "unknown skip layer '{layer}'; expected one of {}",
                SKIP_LAYERS.join(", ")
            )));
        }
        if layer == "*" {
            return Ok(vec!["*".to_string()]);
        }
        if !layers.iter().any(|item| item == layer) {
            layers.push(layer.to_string());
        }
    }
    if layers.is_empty() {
        return Err(ApiError::BadRequest(
            "skip_layers must name at least one layer or '*'".to_string(),
        ));
    }
    Ok(layers)
}

/// Whether this update makes the stored scope live again, even though the
/// payload carries no scope field. Re-enabling an exception that needs a
/// capability the fleet lacks must be rejected, not silently pushed.
///
/// Semantics:
/// - `touches_scope` → always check (the payload rewrites the scope).
/// - `enabling && !stored_enabled` → check (re-enabling makes the stored
///   scope live on agents that may not support it).
/// - otherwise → no check: `enabled: true` on an already-enabled row is an
///   idempotent no-op, and a disabling or note-only edit never changes
///   detection behaviour on the edge.
fn update_requires_capability_check(
    touches_scope: bool,
    enabling: bool,
    stored_enabled: bool,
) -> bool {
    touches_scope || (enabling && !stored_enabled)
}

fn validate_note(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let note = raw.map(str::trim).filter(|value| !value.is_empty());
    if let Some(note) = note {
        if note.chars().count() > MAX_NOTE_LEN {
            return Err(ApiError::BadRequest(format!(
                "note accepts at most {MAX_NOTE_LEN} characters"
            )));
        }
    }
    Ok(note.map(str::to_string))
}

/// `GET /api/v1/sites/{site_id}/path-exceptions`
async fn list_exceptions(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<PathExceptionView>>, ApiError> {
    let site_id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, site_id, &current).await?;
    let rows = path_exceptions::Entity::find()
        .filter(path_exceptions::Column::SiteId.eq(site_id))
        .order_by_asc(path_exceptions::Column::Path)
        .all(&state.db)
        .await?;
    Ok(Json(
        rows.into_iter().map(PathExceptionView::from).collect(),
    ))
}

/// `GET /api/v1/sites/{site_id}/path-exceptions/{id}`
async fn show_exception(
    State(state): State<AppState>,
    current: AuthUser,
    Path((site_id, id)): Path<(String, String)>,
) -> Result<Json<PathExceptionView>, ApiError> {
    let site_id = parse_uuid(&site_id, "site id")?;
    let id = parse_uuid(&id, "path exception id")?;
    load_site_read(&state.db, site_id, &current).await?;
    let row = find_exception(&state.db, site_id, id).await?;
    Ok(Json(PathExceptionView::from(row)))
}

/// `POST /api/v1/sites/{site_id}/path-exceptions`
async fn create_exception(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
    Json(payload): Json<PathExceptionRequest>,
) -> Result<Json<PathExceptionView>, ApiError> {
    let site_id = parse_uuid(&site_id, "site id")?;
    let tx = crate::config_history::begin_site_change(&state.db, site_id).await?;
    load_site_write(&tx, site_id, &current).await?;

    let match_type = validate_match_type(payload.match_type.as_deref())?;
    let path = validate_path(
        payload.path.as_deref().ok_or_else(|| {
            ApiError::BadRequest("path is required".to_string())
        })?,
        &match_type,
    )?;
    // Never infer "skip everything" from a missing field: a script that
    // forgets `skip_layers` must not create a total bypass. The console
    // always sends an explicit list, and `*` remains available on request.
    let skip_layers = validate_skip_layers(
        payload.skip_layers.as_deref().ok_or_else(|| {
            ApiError::BadRequest(
                "skip_layers is required; use [\"*\"] to skip every layer"
                    .to_string(),
            )
        })?,
    )?;
    let note = validate_note(payload.note.as_deref())?;

    // Capability gate: `skip_layers` is validated non-empty above, so every
    // created exception changes detection behaviour on the edge. A regex
    // match type additionally needs a data plane that implements regex
    // scopes at all (see `capabilities` for the evidence trail).
    capabilities::ensure_path_exception_supported(
        &tx,
        site_id,
        &match_type,
        &skip_layers,
    )
    .await?;

    let count = path_exceptions::Entity::find()
        .filter(path_exceptions::Column::SiteId.eq(site_id))
        .all(&tx)
        .await?
        .len();
    if count >= MAX_PATH_EXCEPTIONS {
        return Err(ApiError::BadRequest(format!(
            "a site accepts at most {MAX_PATH_EXCEPTIONS} path exceptions"
        )));
    }
    let duplicate = path_exceptions::Entity::find()
        .filter(path_exceptions::Column::SiteId.eq(site_id))
        .filter(path_exceptions::Column::Path.eq(&path))
        .one(&tx)
        .await?;
    if duplicate.is_some() {
        return Err(ApiError::Conflict(format!(
            "a path exception for '{path}' already exists on this site"
        )));
    }

    let now = Utc::now();
    let model = path_exceptions::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(site_id),
        path: Set(path),
        match_type: Set(match_type),
        skip_layers: Set(skip_layers),
        note: Set(note),
        log_hits: Set(payload.log_hits.unwrap_or(false)),
        enabled: Set(payload.enabled.unwrap_or(true)),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&tx)
    .await?;

    tracing::info!(
        site_id = %site_id,
        exception_id = %model.id,
        actor = %current.email,
        "path exception created"
    );
    finish_site_change(&state, tx, site_id, &current.email).await?;
    Ok(Json(PathExceptionView::from(model)))
}

/// `PUT /api/v1/sites/{site_id}/path-exceptions/{id}`
async fn update_exception(
    State(state): State<AppState>,
    current: AuthUser,
    Path((site_id, id)): Path<(String, String)>,
    Json(payload): Json<PathExceptionRequest>,
) -> Result<Json<PathExceptionView>, ApiError> {
    let site_id = parse_uuid(&site_id, "site id")?;
    let id = parse_uuid(&id, "path exception id")?;
    let tx = crate::config_history::begin_site_change(&state.db, site_id).await?;
    load_site_write(&tx, site_id, &current).await?;

    let row = find_exception(&tx, site_id, id).await?;
    let stored_skip_layers = row.skip_layers.clone();
    let stored_enabled = row.enabled;
    let mut match_type = row.match_type.clone();
    if payload.match_type.is_some() {
        match_type = validate_match_type(payload.match_type.as_deref())?;
    }
    let mut active: path_exceptions::ActiveModel = row.into();
    if let Some(path) = payload.path.as_deref() {
        let path = validate_path(path, &match_type)?;
        let duplicate = path_exceptions::Entity::find()
            .filter(path_exceptions::Column::SiteId.eq(site_id))
            .filter(path_exceptions::Column::Path.eq(&path))
            .filter(path_exceptions::Column::Id.ne(id))
            .one(&tx)
            .await?;
        if duplicate.is_some() {
            return Err(ApiError::Conflict(format!(
                "a path exception for '{path}' already exists on this site"
            )));
        }
        active.path = Set(path);
    }
    if payload.match_type.is_some() {
        // Re-validate the stored path against the new match type: switching to
        // `wildcard` must not silently keep a plain path (no trailing `*`).
        let stored_path = active.path.clone().unwrap();
        let checked = validate_path(&stored_path, &match_type)?;
        active.path = Set(checked);
        active.match_type = Set(match_type.clone());
    }
    if let Some(layers) = payload.skip_layers.as_deref() {
        active.skip_layers = Set(validate_skip_layers(layers)?);
    }
    if payload.note.is_some() {
        active.note = Set(validate_note(payload.note.as_deref())?);
    }
    if let Some(log_hits) = payload.log_hits {
        active.log_hits = Set(log_hits);
    }
    if let Some(enabled) = payload.enabled {
        active.enabled = Set(enabled);
    }
    active.updated_at = Set(Utc::now());

    // Capability gate on the *effective* scope after this partial update:
    // the payload touching the scope, or re-enabling a disabled exception
    // (which makes the stored scope live again), both run the gate, so a
    // regex/skip_layers exception cannot be silently re-armed on an old
    // agent. A note-only edit on an already-enabled row is never blocked.
    let touches_scope = payload.path.is_some()
        || payload.match_type.is_some()
        || payload.skip_layers.is_some();
    if update_requires_capability_check(
        touches_scope,
        payload.enabled == Some(true),
        stored_enabled,
    ) {
        let effective_layers =
            payload.skip_layers.clone().unwrap_or(stored_skip_layers);
        capabilities::ensure_path_exception_supported(
            &tx,
            site_id,
            &match_type,
            &effective_layers,
        )
        .await?;
    }

    let model = active.update(&tx).await?;
    tracing::info!(
        site_id = %site_id,
        exception_id = %id,
        actor = %current.email,
        "path exception updated"
    );
    finish_site_change(&state, tx, site_id, &current.email).await?;
    Ok(Json(PathExceptionView::from(model)))
}

/// `DELETE /api/v1/sites/{site_id}/path-exceptions/{id}`
async fn delete_exception(
    State(state): State<AppState>,
    current: AuthUser,
    Path((site_id, id)): Path<(String, String)>,
) -> Result<axum::http::StatusCode, ApiError> {
    let site_id = parse_uuid(&site_id, "site id")?;
    let id = parse_uuid(&id, "path exception id")?;
    let tx = crate::config_history::begin_site_change(&state.db, site_id).await?;
    load_site_write(&tx, site_id, &current).await?;

    let result = path_exceptions::Entity::delete_many()
        .filter(path_exceptions::Column::SiteId.eq(site_id))
        .filter(path_exceptions::Column::Id.eq(id))
        .exec(&tx)
        .await?;
    if result.rows_affected == 0 {
        return Err(ApiError::NotFound(format!(
            "path exception {id} not found"
        )));
    }
    tracing::info!(
        site_id = %site_id,
        exception_id = %id,
        actor = %current.email,
        "path exception deleted"
    );
    finish_site_change(&state, tx, site_id, &current.email).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

async fn find_exception(
    db: &impl sea_orm::ConnectionTrait,
    site_id: Uuid,
    id: Uuid,
) -> Result<path_exceptions::Model, ApiError> {
    path_exceptions::Entity::find_by_id(id)
        .filter(path_exceptions::Column::SiteId.eq(site_id))
        .one(db)
        .await?
        .ok_or_else(|| {
            ApiError::NotFound(format!("path exception {id} not found"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_exact_paths_reject_wildcards() {
        assert!(validate_path("/api/health", "prefix").is_ok());
        assert!(validate_path("/api/*", "prefix").is_err());
    }

    #[test]
    fn optional_path_empty_means_the_whole_site() {
        assert_eq!(
            validate_optional_path("", Some("regex")).unwrap(),
            (String::new(), "prefix".to_string())
        );
        assert_eq!(
            validate_optional_path("   ", None).unwrap(),
            (String::new(), "prefix".to_string())
        );
    }

    #[test]
    fn optional_path_reuses_the_exception_rules() {
        assert_eq!(
            validate_optional_path("/admin", None).unwrap(),
            ("/admin".to_string(), "prefix".to_string())
        );
        assert_eq!(
            validate_optional_path("^/api/(v1|v2)/", Some("regex")).unwrap(),
            ("^/api/(v1|v2)/".to_string(), "regex".to_string())
        );
        assert!(validate_optional_path("admin", None).is_err());
        assert!(validate_optional_path("^/broken(", Some("regex")).is_err());
        assert!(validate_optional_path("/api", Some("glob")).is_err());
    }

    #[test]
    fn wildcard_requires_a_single_trailing_star() {
        assert_eq!(
            validate_path("/api/*", "wildcard").unwrap(),
            "/api/*".to_string()
        );
        assert!(validate_path("/api", "wildcard").is_err());
        assert!(validate_path("/a/*/b", "wildcard").is_err());
        assert!(validate_path("*", "wildcard").is_err());
    }

    #[test]
    fn paths_must_be_request_paths() {
        assert!(validate_path("api/health", "prefix").is_err());
        assert!(validate_path("/api health", "prefix").is_err());
        assert!(
            validate_path(&format!("/{}", "a".repeat(600)), "prefix").is_err()
        );
        assert!(validate_path("/api\u{7}", "prefix").is_err());
    }

    #[test]
    fn skip_layers_collapse_and_reject_unknown_tokens() {
        assert_eq!(
            validate_skip_layers(&["*".to_string()]).unwrap(),
            vec!["*"]
        );
        assert_eq!(
            validate_skip_layers(&[
                "waf".to_string(),
                "bot".to_string(),
                "waf".to_string()
            ])
            .unwrap(),
            vec!["waf", "bot"]
        );
        assert!(validate_skip_layers(&[]).is_err());
        assert!(validate_skip_layers(&["nope".to_string()]).is_err());
    }

    #[test]
    fn match_types_include_regex() {
        assert_eq!(validate_match_type(None).unwrap(), "prefix");
        assert_eq!(validate_match_type(Some("regex")).unwrap(), "regex");
        assert!(validate_match_type(Some("glob")).is_err());
    }

    #[test]
    fn note_only_edits_never_trigger_the_capability_check() {
        // Note-only edit on an enabled row: not a scope change.
        assert!(!update_requires_capability_check(false, false, true));
        // Note-only edit on a disabled row: still does not arm the scope.
        assert!(!update_requires_capability_check(false, false, false));
    }

    #[test]
    fn re_enabling_a_disabled_exception_requires_the_check() {
        // `{"enabled": true}` on a disabled row re-arms the stored scope.
        assert!(update_requires_capability_check(false, true, false));
    }

    #[test]
    fn enabling_an_already_enabled_row_is_an_idempotent_noop() {
        // `enabled: true` on an already-enabled row changes nothing on the
        // edge, so a historical legacy scope is not re-gated here.
        assert!(!update_requires_capability_check(false, true, true));
    }

    #[test]
    fn scope_touching_edits_always_require_the_check() {
        assert!(update_requires_capability_check(true, false, true));
        assert!(update_requires_capability_check(true, false, false));
        assert!(update_requires_capability_check(true, true, false));
        assert!(update_requires_capability_check(true, true, true));
    }

    #[test]
    fn regex_paths_compile_and_keep_the_shared_limits() {
        assert_eq!(
            validate_path("^/api/(v1|v2)/", "regex").unwrap(),
            "^/api/(v1|v2)/".to_string()
        );
        // `*` and `?` are operators here, and anchoring is the author's choice.
        assert!(validate_path("/api/.*", "regex").is_ok());
        // An unparsable pattern is refused at save time, not shipped.
        assert!(validate_path("^/api/(", "regex").is_err());
        assert!(validate_path("/api health", "regex").is_err());
        assert!(
            validate_path(&format!("/{}", "a".repeat(600)), "regex").is_err()
        );
    }
}
