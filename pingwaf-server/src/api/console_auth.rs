//! Console authentication policy and break-glass administration.
//!
//! The console has its own login policy, separate from any site's access
//! control: local password, Passkey and console-only OIDC can each be turned
//! off, and "only OIDC" is guarded by a local break-glass administrator plus at
//! least one working OIDC administrator identity.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::Utc;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, Set,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::middleware::AdminUser;
use crate::models::{
    auth_source, console_auth_setting, console_oidc_provider,
    console_role_mapping, console_user_identity, role, user,
};

/// Substituted for a stored console OIDC client secret in every API response.
pub const CONSOLE_OIDC_SECRET_MASK: &str = "***";
const MAX_PROVIDER_NAME: usize = 128;
const MAX_ISSUER: usize = 512;
const MAX_CLIENT_ID: usize = 255;
const MAX_CLIENT_SECRET: usize = 1024;
const MAX_SCOPES: usize = 32;
const MAX_SCOPE: usize = 128;
const MAX_CLAIM: usize = 256;
const MAX_MAPPING_VALUE: usize = 512;

/// Default policy used when the singleton row is absent (for example during a
/// test that builds a bare schema). Migration 000128 seeds the real row.
fn defaults() -> console_auth_setting::Model {
    console_auth_setting::Model {
        id: 1,
        password_enabled: true,
        passkey_enabled: true,
        oidc_enabled: false,
        updated_at: Utc::now(),
    }
}

/// Loads the singleton policy, creating the default row if a test or an
/// out-of-band restore removed it.
pub async fn load_settings(
    state: &AppState,
) -> Result<console_auth_setting::Model, ApiError> {
    if let Some(row) = console_auth_setting::Entity::find_by_id(1)
        .one(&state.db)
        .await?
    {
        return Ok(row);
    }
    let row = defaults();
    console_auth_setting::ActiveModel {
        id: Set(row.id),
        password_enabled: Set(row.password_enabled),
        passkey_enabled: Set(row.passkey_enabled),
        oidc_enabled: Set(row.oidc_enabled),
        updated_at: Set(row.updated_at),
    }
    .insert(&state.db)
    .await?;
    Ok(row)
}

/// The local administrator that may still sign in when local login is off.
pub async fn break_glass_admin(
    state: &AppState,
) -> Result<Option<user::Model>, ApiError> {
    Ok(user::Entity::find()
        .filter(user::Column::BreakGlass.eq(true))
        .filter(user::Column::Disabled.eq(false))
        .filter(user::Column::Role.eq(role::ADMIN))
        .filter(user::Column::AuthSource.eq(auth_source::LOCAL))
        .one(&state.db)
        .await?)
}

/// Number of enabled administrators reachable through an enabled console OIDC
/// identity. This is the second half of the "only OIDC" guard.
pub async fn oidc_admin_count(state: &AppState) -> Result<i64, ApiError> {
    let sql = "SELECT COUNT(DISTINCT u.id)::BIGINT AS count \
               FROM console_user_identities i \
               JOIN users u ON u.id = i.user_id \
               JOIN console_oidc_providers p ON p.id = i.provider_id \
               WHERE u.role = $1 AND u.disabled = false \
                 AND p.enabled = true";
    let row = sea_orm::ConnectionTrait::query_one(
        &state.db,
        sea_orm::Statement::from_sql_and_values(
            state.db.get_database_backend(),
            sql,
            [role::ADMIN.into()],
        ),
    )
    .await?
    .ok_or_else(|| ApiError::Internal("count query returned no row".into()))?;
    Ok(row.try_get("", "count")?)
}

/// Count enabled console OIDC providers.
pub async fn enabled_provider_count(state: &AppState) -> Result<i64, ApiError> {
    Ok(console_oidc_provider::Entity::find()
        .filter(console_oidc_provider::Column::Enabled.eq(true))
        .count(&state.db)
        .await? as i64)
}

#[derive(Debug, Serialize)]
pub struct BreakGlassView {
    pub id: uuid::Uuid,
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct PolicyView {
    pub password_enabled: bool,
    pub passkey_enabled: bool,
    pub oidc_enabled: bool,
    pub oidc_only: bool,
    pub break_glass_admin: Option<BreakGlassView>,
    pub oidc_admin_count: i64,
    pub enabled_provider_count: i64,
    pub can_enable_oidc_only: bool,
    /// Human-readable reasons OIDC-only is currently refused.
    pub blockers: Vec<&'static str>,
}

async fn view(state: &AppState) -> Result<PolicyView, ApiError> {
    let settings = load_settings(state).await?;
    let break_glass = break_glass_admin(state).await?;
    let oidc_admin_count = oidc_admin_count(state).await?;
    let enabled_provider_count = enabled_provider_count(state).await?;
    let mut blockers = Vec::new();
    if enabled_provider_count == 0 {
        blockers.push("no enabled console OIDC provider");
    }
    if break_glass.is_none() {
        blockers.push("no enabled local break-glass administrator");
    }
    if oidc_admin_count == 0 {
        blockers.push("no enabled OIDC administrator identity");
    }
    Ok(PolicyView {
        password_enabled: settings.password_enabled,
        passkey_enabled: settings.passkey_enabled,
        oidc_enabled: settings.oidc_enabled,
        oidc_only: !settings.password_enabled
            && !settings.passkey_enabled
            && settings.oidc_enabled,
        break_glass_admin: break_glass.map(|account| BreakGlassView {
            id: account.id,
            email: account.email,
        }),
        oidc_admin_count,
        enabled_provider_count,
        can_enable_oidc_only: blockers.is_empty(),
        blockers,
    })
}

#[derive(Debug, Deserialize, Default)]
pub struct PolicyUpdate {
    #[serde(default)]
    pub password_enabled: Option<bool>,
    #[serde(default)]
    pub passkey_enabled: Option<bool>,
    #[serde(default)]
    pub oidc_enabled: Option<bool>,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/console-auth/policy", get(show_policy).put(update_policy))
        .route(
            "/console-auth/providers",
            get(list_providers).post(create_provider),
        )
        .route(
            "/console-auth/providers/{provider_id}",
            get(show_provider)
                .put(update_provider)
                .delete(delete_provider),
        )
        .route(
            "/console-auth/providers/{provider_id}/role-mappings",
            get(list_role_mappings).post(create_role_mapping),
        )
        .route(
            "/console-auth/providers/{provider_id}/role-mappings/{mapping_id}",
            put(update_role_mapping).delete(delete_role_mapping),
        )
        .route(
            "/console-auth/users/{user_id}/identities",
            get(list_identities),
        )
        .route(
            "/console-auth/users/{user_id}/identities/{identity_id}",
            axum::routing::delete(delete_identity),
        )
        .route(
            "/console-auth/users/{user_id}/link/{provider_id}",
            axum::routing::post(start_link),
        )
}

async fn show_policy(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<PolicyView>, ApiError> {
    Ok(Json(view(&state).await?))
}

async fn update_policy(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(payload): Json<PolicyUpdate>,
) -> Result<Json<PolicyView>, ApiError> {
    let current = load_settings(&state).await?;
    let password_enabled =
        payload.password_enabled.unwrap_or(current.password_enabled);
    let passkey_enabled =
        payload.passkey_enabled.unwrap_or(current.passkey_enabled);
    let oidc_enabled = payload.oidc_enabled.unwrap_or(current.oidc_enabled);

    if !password_enabled && !passkey_enabled && !oidc_enabled {
        return Err(ApiError::BadRequest(
            "at least one console sign-in method must stay enabled".into(),
        ));
    }

    let oidc_only = !password_enabled && !passkey_enabled && oidc_enabled;
    if oidc_only {
        let break_glass = break_glass_admin(&state).await?;
        if break_glass.is_none() {
            return Err(ApiError::Conflict(
                "OIDC-only login requires an enabled local break-glass administrator"
                    .into(),
            ));
        }
        if enabled_provider_count(&state).await? == 0 {
            return Err(ApiError::Conflict(
                "OIDC-only login requires an enabled console OIDC provider"
                    .into(),
            ));
        }
        if oidc_admin_count(&state).await? == 0 {
            return Err(ApiError::Conflict(
                "OIDC-only login requires an enabled OIDC administrator identity"
                    .into(),
            ));
        }
    }

    let local_was_enabled = current.password_enabled || current.passkey_enabled;
    let local_now_enabled = password_enabled || passkey_enabled;
    let oidc_was_enabled = current.oidc_enabled;
    let revoke_local = local_was_enabled && !local_now_enabled;
    let revoke_oidc = oidc_was_enabled && !oidc_enabled;

    let mut active: console_auth_setting::ActiveModel = current.into();
    active.password_enabled = Set(password_enabled);
    active.passkey_enabled = Set(passkey_enabled);
    active.oidc_enabled = Set(oidc_enabled);
    active.updated_at = Set(Utc::now());
    active.update(&state.db).await?;

    // Enforce the new policy on existing sessions immediately. Local sessions
    // are revoked only when every local method is off; the break-glass account
    // is exempt so the emergency path keeps working.
    if revoke_local {
        user::Entity::update_many()
            .col_expr(
                user::Column::TokenVersion,
                Expr::col(user::Column::TokenVersion).add(1),
            )
            .filter(user::Column::AuthSource.eq(auth_source::LOCAL))
            .filter(user::Column::BreakGlass.eq(false))
            .exec(&state.db)
            .await?;
    }
    if revoke_oidc {
        user::Entity::update_many()
            .col_expr(
                user::Column::TokenVersion,
                Expr::col(user::Column::TokenVersion).add(1),
            )
            .filter(user::Column::AuthSource.eq(auth_source::OIDC))
            .exec(&state.db)
            .await?;
    }

    tracing::info!(
        password_enabled,
        passkey_enabled,
        oidc_enabled,
        "console login policy updated"
    );
    Ok(Json(view(&state).await?))
}

/// True when a user may use a local factor under the current policy.
pub async fn local_login_allowed(
    state: &AppState,
    account: &user::Model,
) -> Result<bool, ApiError> {
    if account.break_glass {
        return Ok(true);
    }
    let settings = load_settings(state).await?;
    Ok(settings.password_enabled || settings.passkey_enabled)
}

/// True when the password form is allowed for this account.
pub async fn password_login_allowed(
    state: &AppState,
    account: &user::Model,
) -> Result<bool, ApiError> {
    if account.break_glass {
        return Ok(true);
    }
    Ok(load_settings(state).await?.password_enabled)
}

/// True when a passkey ceremony is allowed for this account.
pub async fn passkey_login_allowed(
    state: &AppState,
    account: &user::Model,
) -> Result<bool, ApiError> {
    if account.break_glass {
        return Ok(true);
    }
    Ok(load_settings(state).await?.passkey_enabled)
}

/// Test-only helper: the number of break-glass rows (partial unique index is
/// the real guard, this gives the API a clear error first).
pub async fn break_glass_exists(
    state: &AppState,
    except: Option<uuid::Uuid>,
) -> Result<bool, ApiError> {
    let mut query =
        user::Entity::find().filter(user::Column::BreakGlass.eq(true));
    if let Some(id) = except {
        query = query.filter(user::Column::Id.ne(id));
    }
    Ok(query.one(&state.db).await?.is_some())
}

/// Kept private to this module: no route returns raw identity rows.
#[allow(dead_code)]
async fn identity_count(
    state: &AppState,
    user_id: uuid::Uuid,
) -> Result<u64, ApiError> {
    Ok(console_user_identity::Entity::find()
        .filter(console_user_identity::Column::UserId.eq(user_id))
        .count(&state.db)
        .await?)
}

// ─── Console OIDC providers ───────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct ProviderView {
    pub id: uuid::Uuid,
    pub name: String,
    pub enabled: bool,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Vec<String>,
    pub auto_provision: bool,
    pub allow_private_network: bool,
    pub allow_insecure_http: bool,
    pub callback_url: Option<String>,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateProviderRequest {
    pub name: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub auto_provision: Option<bool>,
    #[serde(default)]
    pub allow_private_network: Option<bool>,
    #[serde(default)]
    pub allow_insecure_http: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdateProviderRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    /// `"***"` keeps the stored secret; `""` clears it.
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub auto_provision: Option<bool>,
    #[serde(default)]
    pub allow_private_network: Option<bool>,
    #[serde(default)]
    pub allow_insecure_http: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct RoleMappingRequest {
    pub claim: String,
    pub operator: String,
    #[serde(default)]
    pub value: String,
    pub role: String,
    #[serde(default = "default_mapping_priority")]
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct RoleMappingView {
    pub id: uuid::Uuid,
    pub provider_id: uuid::Uuid,
    pub claim: String,
    pub operator: String,
    pub value: String,
    pub role: String,
    pub priority: i32,
    pub enabled: bool,
}

fn default_mapping_priority() -> i32 {
    100
}

fn default_true() -> bool {
    true
}

fn callback_url(state: &AppState, provider_id: uuid::Uuid) -> Option<String> {
    let base = state
        .config
        .public_url
        .as_deref()
        .or(state.config.passkey_origin.as_deref())?
        .trim_end_matches('/');
    Some(format!("{base}/api/v1/auth/oidc/{provider_id}/callback"))
}

fn view_provider(
    state: &AppState,
    row: console_oidc_provider::Model,
) -> Result<ProviderView, ApiError> {
    let scopes: Vec<String> = serde_json::from_value(row.scopes.clone())
        .map_err(|err| ApiError::Internal(err.to_string()))?;
    Ok(ProviderView {
        id: row.id,
        name: row.name,
        enabled: row.enabled,
        issuer: row.issuer,
        client_id: row.client_id,
        client_secret: if row.client_secret.is_empty() {
            String::new()
        } else {
            CONSOLE_OIDC_SECRET_MASK.to_string()
        },
        scopes,
        auto_provision: row.auto_provision,
        allow_private_network: row.allow_private_network,
        allow_insecure_http: row.allow_insecure_http,
        callback_url: callback_url(state, row.id),
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

fn normalise_scopes(raw: Option<Vec<String>>) -> Result<Vec<String>, ApiError> {
    let mut scopes = raw.unwrap_or_else(|| {
        vec!["openid".into(), "email".into(), "profile".into()]
    });
    for scope in &mut scopes {
        *scope = scope.trim().to_string();
        if scope.is_empty() || scope.len() > MAX_SCOPE {
            return Err(ApiError::BadRequest(
                "a scope must be 1-128 characters".into(),
            ));
        }
    }
    scopes.sort();
    scopes.dedup();
    if !scopes.iter().any(|scope| scope == "openid") {
        scopes.insert(0, "openid".into());
    }
    if scopes.len() > MAX_SCOPES {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_SCOPES} scopes are allowed"
        )));
    }
    Ok(scopes)
}

fn validate_issuer(
    raw: &str,
    allow_private: bool,
    allow_insecure: bool,
) -> Result<String, ApiError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > MAX_ISSUER {
        return Err(ApiError::BadRequest("an issuer URL is required".into()));
    }
    let url = Url::parse(trimmed).map_err(|_| {
        ApiError::BadRequest("issuer is not a valid URL".into())
    })?;
    let scheme = url.scheme();
    if scheme != "https" && !(allow_insecure && scheme == "http") {
        return Err(ApiError::BadRequest(
            "issuer must use https; http requires allow_insecure_http".into(),
        ));
    }
    if url.username() != "" || url.password().is_some() {
        return Err(ApiError::BadRequest(
            "issuer must not contain credentials".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ApiError::BadRequest(
            "issuer must not contain a query or fragment".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| ApiError::BadRequest("issuer has no host".into()))?;
    if !allow_private {
        let private = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => crate::notify::login_anomaly::is_private(ip),
            Err(_) => crate::notify::login_anomaly::is_private_hostname(host),
        };
        if private {
            return Err(ApiError::BadRequest(
                "issuer points at a private network; enable allow_private_network explicitly"
                    .into(),
            ));
        }
    }
    if host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
        matches!(ip, std::net::IpAddr::V4(v4) if v4.is_link_local())
            || matches!(ip, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local())
    }) {
        return Err(ApiError::BadRequest(
            "issuer must not point at a link-local/metadata address".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_provider_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > MAX_PROVIDER_NAME {
        return Err(ApiError::BadRequest(
            "a provider name of 1-128 characters is required".into(),
        ));
    }
    Ok(name.to_string())
}

fn validate_client_id(raw: &str) -> Result<String, ApiError> {
    let id = raw.trim();
    if id.is_empty() || id.len() > MAX_CLIENT_ID {
        return Err(ApiError::BadRequest(
            "a client id of 1-255 characters is required".into(),
        ));
    }
    Ok(id.to_string())
}

fn validate_secret(raw: Option<String>) -> Result<Option<String>, ApiError> {
    match raw {
        None => Ok(None),
        Some(secret) if secret == CONSOLE_OIDC_SECRET_MASK => Ok(None),
        Some(secret) => {
            let secret = secret.trim().to_string();
            if secret.len() > MAX_CLIENT_SECRET {
                return Err(ApiError::BadRequest(
                    "client secret is too long".into(),
                ));
            }
            Ok(Some(secret))
        },
    }
}

async fn provider_row(
    state: &AppState,
    provider_id: &str,
) -> Result<console_oidc_provider::Model, ApiError> {
    let id = uuid::Uuid::parse_str(provider_id)
        .map_err(|_| ApiError::BadRequest("invalid provider id".into()))?;
    console_oidc_provider::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".into()))
}

async fn enabled_mapping_count(
    state: &AppState,
    provider_id: uuid::Uuid,
) -> Result<u64, ApiError> {
    Ok(console_role_mapping::Entity::find()
        .filter(console_role_mapping::Column::ProviderId.eq(provider_id))
        .filter(console_role_mapping::Column::Enabled.eq(true))
        .count(&state.db)
        .await?)
}

async fn revoke_provider_sessions(
    state: &AppState,
    provider_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let user_ids: Vec<uuid::Uuid> = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::ProviderId.eq(provider_id))
        .all(&state.db)
        .await?
        .into_iter()
        .map(|row| row.user_id)
        .collect();
    if user_ids.is_empty() {
        return Ok(());
    }
    user::Entity::update_many()
        .col_expr(
            user::Column::TokenVersion,
            Expr::col(user::Column::TokenVersion).add(1),
        )
        .filter(user::Column::Id.is_in(user_ids))
        .exec(&state.db)
        .await?;
    Ok(())
}

async fn list_providers(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<Vec<ProviderView>>, ApiError> {
    let rows = console_oidc_provider::Entity::find()
        .order_by_asc(console_oidc_provider::Column::Name)
        .all(&state.db)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(view_provider(&state, row)?);
    }
    Ok(Json(out))
}

async fn create_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(payload): Json<CreateProviderRequest>,
) -> Result<(StatusCode, Json<ProviderView>), ApiError> {
    let name = validate_provider_name(&payload.name)?;
    let allow_private = payload.allow_private_network.unwrap_or(false);
    let allow_insecure = payload.allow_insecure_http.unwrap_or(false);
    if allow_insecure && !allow_private {
        return Err(ApiError::BadRequest(
            "allow_insecure_http requires allow_private_network".into(),
        ));
    }
    let issuer =
        validate_issuer(&payload.issuer, allow_private, allow_insecure)?;
    let client_id = validate_client_id(&payload.client_id)?;
    let client_secret =
        validate_secret(payload.client_secret)?.unwrap_or_default();
    let scopes = normalise_scopes(payload.scopes)?;
    let auto_provision = payload.auto_provision.unwrap_or(false);
    if auto_provision {
        return Err(ApiError::Conflict(
            "create the provider first, add a role mapping, then enable auto-provisioning"
                .into(),
        ));
    }
    let now = Utc::now();
    let row = console_oidc_provider::ActiveModel {
        id: Set(uuid::Uuid::new_v4()),
        name: Set(name),
        enabled: Set(payload.enabled.unwrap_or(false)),
        issuer: Set(issuer),
        client_id: Set(client_id),
        client_secret: Set(client_secret),
        scopes: Set(serde_json::json!(scopes)),
        auto_provision: Set(auto_provision),
        allow_private_network: Set(allow_private),
        allow_insecure_http: Set(allow_insecure),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&state.db)
    .await?;
    tracing::info!(provider_id = %row.id, "console OIDC provider created");
    Ok((StatusCode::CREATED, Json(view_provider(&state, row)?)))
}

async fn show_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
) -> Result<Json<ProviderView>, ApiError> {
    Ok(Json(view_provider(
        &state,
        provider_row(&state, &provider_id).await?,
    )?))
}

async fn update_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
    Json(payload): Json<UpdateProviderRequest>,
) -> Result<Json<ProviderView>, ApiError> {
    let row = provider_row(&state, &provider_id).await?;
    let allow_private = payload
        .allow_private_network
        .unwrap_or(row.allow_private_network);
    let allow_insecure = payload
        .allow_insecure_http
        .unwrap_or(row.allow_insecure_http);
    if allow_insecure && !allow_private {
        return Err(ApiError::BadRequest(
            "allow_insecure_http requires allow_private_network".into(),
        ));
    }
    let provider_id = row.id;
    let row_enabled = row.enabled;
    let row_auto_provision = row.auto_provision;
    let row_scopes = row.scopes.clone();
    let name = match payload.name {
        Some(name) => validate_provider_name(&name)?,
        None => row.name.clone(),
    };
    let issuer = match payload.issuer {
        Some(issuer) => {
            validate_issuer(&issuer, allow_private, allow_insecure)?
        },
        None => validate_issuer(&row.issuer, allow_private, allow_insecure)?,
    };
    let client_id = match payload.client_id {
        Some(id) => validate_client_id(&id)?,
        None => row.client_id.clone(),
    };
    let client_secret = match validate_secret(payload.client_secret)? {
        Some(secret) => secret,
        None => row.client_secret.clone(),
    };
    let scopes = match payload.scopes {
        Some(scopes) => normalise_scopes(Some(scopes))?,
        None => serde_json::from_value(row_scopes.clone())
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    };
    let auto_provision = payload.auto_provision.unwrap_or(row_auto_provision);
    if auto_provision && enabled_mapping_count(&state, provider_id).await? == 0
    {
        return Err(ApiError::Conflict(
            "auto-provisioning requires at least one enabled role mapping"
                .into(),
        ));
    }
    let mut active: console_oidc_provider::ActiveModel = row.into();
    active.name = Set(name);
    active.enabled = Set(payload.enabled.unwrap_or(row_enabled));
    active.issuer = Set(issuer);
    active.client_id = Set(client_id);
    active.client_secret = Set(client_secret);
    active.scopes = Set(serde_json::json!(scopes));
    active.auto_provision = Set(auto_provision);
    active.allow_private_network = Set(allow_private);
    active.allow_insecure_http = Set(allow_insecure);
    active.updated_at = Set(Utc::now());
    let updated = active.update(&state.db).await?;
    tracing::info!(provider_id = %updated.id, "console OIDC provider updated");
    Ok(Json(view_provider(&state, updated)?))
}

async fn delete_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
) -> Result<StatusCode, ApiError> {
    let row = provider_row(&state, &provider_id).await?;
    let identities = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::ProviderId.eq(row.id))
        .count(&state.db)
        .await?;
    if identities > 0 {
        return Err(ApiError::Conflict(
            "unlink every console identity from this provider first".into(),
        ));
    }
    console_oidc_provider::Entity::delete_by_id(row.id)
        .exec(&state.db)
        .await?;
    tracing::info!(provider_id = %row.id, "console OIDC provider deleted");
    Ok(StatusCode::NO_CONTENT)
}

async fn list_role_mappings(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
) -> Result<Json<Vec<RoleMappingView>>, ApiError> {
    let provider = provider_row(&state, &provider_id).await?;
    let rows = console_role_mapping::Entity::find()
        .filter(console_role_mapping::Column::ProviderId.eq(provider.id))
        .order_by_asc(console_role_mapping::Column::Priority)
        .order_by_asc(console_role_mapping::Column::Id)
        .all(&state.db)
        .await?;
    Ok(Json(rows.into_iter().map(mapping_view).collect()))
}

fn mapping_view(row: console_role_mapping::Model) -> RoleMappingView {
    RoleMappingView {
        id: row.id,
        provider_id: row.provider_id,
        claim: row.claim,
        operator: row.operator,
        value: row.value,
        role: row.role,
        priority: row.priority,
        enabled: row.enabled,
    }
}

fn validate_mapping(payload: &RoleMappingRequest) -> Result<(), ApiError> {
    if payload.claim.trim().is_empty() || payload.claim.len() > MAX_CLAIM {
        return Err(ApiError::BadRequest(
            "a claim of 1-256 characters is required".into(),
        ));
    }
    if !crate::models::console_auth::role_mapping_operator::is_valid(
        &payload.operator,
    ) {
        return Err(ApiError::BadRequest("invalid mapping operator".into()));
    }
    if !role::is_valid(&payload.role) {
        return Err(ApiError::BadRequest("invalid mapping role".into()));
    }
    if payload.value.len() > MAX_MAPPING_VALUE {
        return Err(ApiError::BadRequest("mapping value is too long".into()));
    }
    if payload.operator != "exists" && payload.value.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "a mapping value is required unless operator is exists".into(),
        ));
    }
    Ok(())
}

async fn create_role_mapping(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
    Json(payload): Json<RoleMappingRequest>,
) -> Result<(StatusCode, Json<RoleMappingView>), ApiError> {
    let provider = provider_row(&state, &provider_id).await?;
    validate_mapping(&payload)?;
    let now = Utc::now();
    let row = console_role_mapping::ActiveModel {
        id: Set(uuid::Uuid::new_v4()),
        provider_id: Set(provider.id),
        claim: Set(payload.claim.trim().to_string()),
        operator: Set(payload.operator),
        value: Set(payload.value.trim().to_string()),
        role: Set(payload.role),
        priority: Set(payload.priority),
        enabled: Set(payload.enabled),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&state.db)
    .await?;
    revoke_provider_sessions(&state, provider.id).await?;
    Ok((StatusCode::CREATED, Json(mapping_view(row))))
}

async fn update_role_mapping(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path((provider_id, mapping_id)): axum::extract::Path<(
        String,
        String,
    )>,
    Json(payload): Json<RoleMappingRequest>,
) -> Result<Json<RoleMappingView>, ApiError> {
    let provider = provider_row(&state, &provider_id).await?;
    validate_mapping(&payload)?;
    let mapping_id = uuid::Uuid::parse_str(&mapping_id)
        .map_err(|_| ApiError::BadRequest("invalid mapping id".into()))?;
    let row = console_role_mapping::Entity::find_by_id(mapping_id)
        .one(&state.db)
        .await?
        .filter(|row| row.provider_id == provider.id)
        .ok_or_else(|| ApiError::NotFound("mapping not found".into()))?;
    if provider.auto_provision
        && row.enabled
        && !payload.enabled
        && enabled_mapping_count(&state, provider.id).await? <= 1
    {
        return Err(ApiError::Conflict(
            "auto-provisioning needs at least one enabled role mapping".into(),
        ));
    }
    let mut active: console_role_mapping::ActiveModel = row.into();
    active.claim = Set(payload.claim.trim().to_string());
    active.operator = Set(payload.operator);
    active.value = Set(payload.value.trim().to_string());
    active.role = Set(payload.role);
    active.priority = Set(payload.priority);
    active.enabled = Set(payload.enabled);
    active.updated_at = Set(Utc::now());
    let updated = active.update(&state.db).await?;
    revoke_provider_sessions(&state, provider.id).await?;
    Ok(Json(mapping_view(updated)))
}

async fn delete_role_mapping(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path((provider_id, mapping_id)): axum::extract::Path<(
        String,
        String,
    )>,
) -> Result<StatusCode, ApiError> {
    let provider = provider_row(&state, &provider_id).await?;
    let mapping_id = uuid::Uuid::parse_str(&mapping_id)
        .map_err(|_| ApiError::BadRequest("invalid mapping id".into()))?;
    let row = console_role_mapping::Entity::find_by_id(mapping_id)
        .one(&state.db)
        .await?
        .filter(|row| row.provider_id == provider.id)
        .ok_or_else(|| ApiError::NotFound("mapping not found".into()))?;
    if provider.auto_provision
        && row.enabled
        && enabled_mapping_count(&state, provider.id).await? <= 1
    {
        return Err(ApiError::Conflict(
            "auto-provisioning needs at least one enabled role mapping".into(),
        ));
    }
    console_role_mapping::Entity::delete_by_id(row.id)
        .exec(&state.db)
        .await?;
    revoke_provider_sessions(&state, provider.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ─── Console identities ───────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct IdentityView {
    pub id: uuid::Uuid,
    pub provider_id: uuid::Uuid,
    pub provider_name: String,
    pub issuer: String,
    pub subject: String,
    pub email_at_link: Option<String>,
    pub created_at: chrono::DateTime<Utc>,
    pub last_login_at: Option<chrono::DateTime<Utc>>,
}

async fn list_identities(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(user_id): axum::extract::Path<String>,
) -> Result<Json<Vec<IdentityView>>, ApiError> {
    let user_id = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("invalid user id".into()))?;
    let rows = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::UserId.eq(user_id))
        .all(&state.db)
        .await?;
    let providers: std::collections::HashMap<uuid::Uuid, String> =
        console_oidc_provider::Entity::find()
            .all(&state.db)
            .await?
            .into_iter()
            .map(|row| (row.id, row.name))
            .collect();
    Ok(Json(
        rows.into_iter()
            .map(|row| IdentityView {
                id: row.id,
                provider_id: row.provider_id,
                provider_name: providers
                    .get(&row.provider_id)
                    .cloned()
                    .unwrap_or_else(|| "deleted provider".into()),
                issuer: row.issuer,
                subject: row.subject,
                email_at_link: row.email_at_link,
                created_at: row.created_at,
                last_login_at: row.last_login_at,
            })
            .collect(),
    ))
}

async fn delete_identity(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path((user_id, identity_id)): axum::extract::Path<(
        String,
        String,
    )>,
) -> Result<StatusCode, ApiError> {
    let user_id = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("invalid user id".into()))?;
    let identity_id = uuid::Uuid::parse_str(&identity_id)
        .map_err(|_| ApiError::BadRequest("invalid identity id".into()))?;
    let identity = console_user_identity::Entity::find_by_id(identity_id)
        .one(&state.db)
        .await?
        .filter(|row| row.user_id == user_id)
        .ok_or_else(|| ApiError::NotFound("identity not found".into()))?;
    console_user_identity::Entity::delete_by_id(identity.id)
        .exec(&state.db)
        .await?;

    let account = user::Entity::find_by_id(user_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
    let is_oidc = account.auth_source == auth_source::OIDC;
    let remaining = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::UserId.eq(user_id))
        .count(&state.db)
        .await?;
    let mut active: user::ActiveModel = account.into();
    active.token_version = Set(active.token_version.unwrap() + 1);
    if is_oidc && remaining == 0 {
        active.disabled = Set(true);
    }
    active.updated_at = Set(Utc::now());
    active.update(&state.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn start_link(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path((user_id, provider_id)): axum::extract::Path<(
        String,
        String,
    )>,
) -> Result<axum::response::Response, ApiError> {
    let user_id = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("invalid user id".into()))?;
    let account = user::Entity::find_by_id(user_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
    if account.auth_source != auth_source::LOCAL || account.disabled {
        return Err(ApiError::BadRequest(
            "only an enabled local account can be linked".into(),
        ));
    }
    let provider = provider_row(&state, &provider_id).await?;
    if !provider.enabled {
        return Err(ApiError::Conflict("provider is disabled".into()));
    }
    crate::api::oidc_login::start_link_response(&state, &provider, user_id)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuers_require_https_unless_insecure_is_opted_in() {
        assert!(
            validate_issuer("https://idp.example.com", false, false).is_ok()
        );
        assert!(
            validate_issuer("http://idp.example.com", false, false).is_err()
        );
        assert!(validate_issuer("http://idp.example.com", true, true).is_ok());
        assert!(
            validate_issuer("https://idp.example.com/", false, false).is_ok()
        );
        assert!(validate_issuer(
            "https://user:pass@idp.example.com",
            false,
            false
        )
        .is_err());
        assert!(validate_issuer("https://idp.example.com?x=1", false, false)
            .is_err());
    }

    #[test]
    fn private_issuers_need_an_explicit_opt_in() {
        assert!(validate_issuer("https://127.0.0.1", false, false).is_err());
        assert!(validate_issuer("https://127.0.0.1", true, false).is_ok());
        assert!(validate_issuer("https://localhost", false, false).is_err());
        assert!(validate_issuer("https://localhost", true, false).is_ok());
        assert!(
            validate_issuer("https://169.254.169.254", true, false).is_err()
        );
    }

    #[test]
    fn scopes_always_include_openid_and_are_deduplicated() {
        let scopes = normalise_scopes(Some(vec![
            "profile".into(),
            " openid ".into(),
            "profile".into(),
        ]))
        .unwrap();
        assert_eq!(scopes, vec!["openid", "profile"]);
        let scopes = normalise_scopes(None).unwrap();
        assert!(scopes.iter().any(|scope| scope == "openid"));
    }

    #[test]
    fn role_mapping_validation_rejects_empty_and_unknown_values() {
        let mut payload = RoleMappingRequest {
            claim: "groups".into(),
            operator: "contains".into(),
            value: "".into(),
            role: "viewer".into(),
            priority: 100,
            enabled: true,
        };
        assert!(validate_mapping(&payload).is_err());
        payload.value = "admins".into();
        assert!(validate_mapping(&payload).is_ok());
        payload.operator = "exists".into();
        payload.value.clear();
        assert!(validate_mapping(&payload).is_ok());
        payload.role = "owner".into();
        assert!(validate_mapping(&payload).is_err());
        payload.role = "admin".into();
        payload.operator = "unknown".into();
        assert!(validate_mapping(&payload).is_err());
    }
}
