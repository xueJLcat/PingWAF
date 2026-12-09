//! Console OIDC browser handshake.
//!
//! The control plane never hands the IdP tokens to the browser. The callback
//! validates the ID token, resolves/creates the console user, and redirects to
//! the SPA with a single-use code; the SPA exchanges that code for the normal
//! dashboard token pair.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use chrono::{Duration, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, Set, TransactionError, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::auth::{issue_tokens, normalise_email, TokenResponse};
use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::oidc;
use crate::models::{
    auth_source, console_oidc_code, console_oidc_provider, console_oidc_state,
    console_role_mapping, console_user_identity, role, user,
};

const STATE_COOKIE: &str = "pingwaf_oidc_state";
const STATE_TTL_SECONDS: i64 = 600;
const CODE_TTL_SECONDS: i64 = 60;
const MAX_NEXT: usize = 2048;

#[derive(Debug, Deserialize)]
pub struct StartQuery {
    #[serde(default)]
    pub next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ExchangeRequest {
    pub code: String,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/oidc/{provider_id}/start", get(start_login))
        .route("/auth/oidc/{provider_id}/callback", get(callback))
        .route("/auth/oidc/exchange", post(exchange))
}

fn random_token() -> String {
    let bytes: [u8; 32] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn hash_token(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

fn safe_next(raw: Option<&str>) -> String {
    let Some(value) = raw else {
        return "/dashboard".into();
    };
    let value = value.trim();
    if value.is_empty()
        || value.len() > MAX_NEXT
        || !value.starts_with('/')
        || value.starts_with("//")
        || value.starts_with("/login")
    {
        "/dashboard".into()
    } else {
        value.to_string()
    }
}

fn public_base(state: &AppState) -> Option<String> {
    state
        .config
        .public_url
        .as_deref()
        .or(state.config.passkey_origin.as_deref())
        .map(|value| value.trim_end_matches('/').to_string())
}

fn callback_url(
    state: &AppState,
    provider_id: Uuid,
) -> Result<String, ApiError> {
    let base = public_base(state).ok_or_else(|| {
        ApiError::BadRequest(
            "console OIDC needs PINGWAF_PUBLIC_URL (or PINGWAF_PASSKEY_ORIGIN)"
                .into(),
        )
    })?;
    let callback = format!("{base}/api/v1/auth/oidc/{provider_id}/callback");
    let parsed = url::Url::parse(&callback).map_err(|_| {
        ApiError::BadRequest(
            "PINGWAF_PUBLIC_URL is not a valid absolute URL".into(),
        )
    })?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(ApiError::BadRequest(
            "PINGWAF_PUBLIC_URL must be an http(s) origin".into(),
        ));
    }
    Ok(callback)
}

fn secure_cookie(state: &AppState) -> bool {
    public_base(state).is_some_and(|base| base.starts_with("https://"))
        || state.config.tls_enabled
}

fn state_cookie(state: &AppState, value: &str, max_age: i64) -> String {
    let secure = if secure_cookie(state) { "; Secure" } else { "" };
    format!(
        "{STATE_COOKIE}={value}; Path=/api/v1; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    )
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| *name == STATE_COOKIE)
        .map(|(_, value)| value.to_string())
}

async fn provider(
    state: &AppState,
    provider_id: &str,
) -> Result<console_oidc_provider::Model, ApiError> {
    let id = Uuid::parse_str(provider_id)
        .map_err(|_| ApiError::BadRequest("invalid provider id".into()))?;
    console_oidc_provider::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".into()))
}

async fn start_login(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<StartQuery>,
) -> Result<Response, ApiError> {
    let settings = crate::api::console_auth::load_settings(&state).await?;
    if !settings.oidc_enabled {
        return Err(ApiError::Forbidden(
            "console OIDC login is disabled".into(),
        )
        .with_code("auth.oidc_disabled"));
    }
    let provider = provider(&state, &provider_id).await?;
    if !provider.enabled {
        return Err(ApiError::Forbidden(
            "this identity provider is disabled".into(),
        )
        .with_code("auth.oidc_provider_disabled"));
    }
    let discovery = oidc::discover(&provider)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let redirect_uri = callback_url(&state, provider.id)?;
    let next = safe_next(query.next.as_deref());
    let state_value = random_token();
    let nonce = random_token();
    let verifier = random_token();
    let now = Utc::now();
    console_oidc_state::ActiveModel {
        state_hash: Set(hash_token(&state_value)),
        provider_id: Set(provider.id),
        nonce: Set(nonce.clone()),
        pkce_verifier: Set(verifier.clone()),
        redirect_after: Set(next),
        link_user_id: Set(None),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(STATE_TTL_SECONDS)),
    }
    .insert(&state.db)
    .await?;

    let scopes: Vec<String> =
        serde_json::from_value(provider.scopes.clone())
            .map_err(|err| ApiError::Internal(err.to_string()))?;
    let mut url = url::Url::parse(&discovery.authorization_endpoint)
        .map_err(|err| ApiError::Internal(err.to_string()))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs
            .append_pair("response_type", "code")
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", &state_value)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256");
    }
    let mut response = Redirect::to(url.as_str()).into_response();
    let cookie = state_cookie(&state, &state_value, STATE_TTL_SECONDS);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie)
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    );
    Ok(response)
}

fn login_error(code: &str) -> Redirect {
    Redirect::to(&format!(
        "/login?error=oidc_failed&reason={}",
        urlencoding::encode(code)
    ))
}

async fn callback(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(error) = query.error {
        tracing::warn!(%error, description = ?query.error_description, "console OIDC provider returned an error");
        return Ok(login_error("provider_error").into_response());
    }
    let Some(code) = query.code else {
        return Ok(login_error("missing_code").into_response());
    };
    let Some(query_state) = query.state else {
        return Ok(login_error("missing_state").into_response());
    };
    let Some(cookie_state) = cookie_value(&headers) else {
        return Ok(login_error("missing_state_cookie").into_response());
    };
    if cookie_state != query_state {
        return Ok(login_error("state_mismatch").into_response());
    }
    let provider = provider(&state, &provider_id).await?;
    if !provider.enabled {
        return Ok(login_error("provider_disabled").into_response());
    }
    let state_hash = hash_token(&query_state);
    let handshake = console_oidc_state::Entity::find_by_id(state_hash)
        .one(&state.db)
        .await?;
    let Some(handshake) = handshake else {
        return Ok(login_error("unknown_state").into_response());
    };
    if handshake.provider_id != provider.id || handshake.expires_at < Utc::now()
    {
        return Ok(login_error("expired_state").into_response());
    }
    if handshake.link_user_id.is_none()
        && !crate::api::console_auth::load_settings(&state)
            .await?
            .oidc_enabled
    {
        return Ok(login_error("provider_disabled").into_response());
    }
    // Consume before the network exchange: a replayed callback must not be
    // able to run the token exchange twice.
    let deleted =
        console_oidc_state::Entity::delete_by_id(handshake.state_hash.clone())
            .exec(&state.db)
            .await?;
    if deleted.rows_affected != 1 {
        return Ok(login_error("state_already_used").into_response());
    }

    let discovery = oidc::discover(&provider)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let redirect_uri = callback_url(&state, provider.id)?;
    let tokens = oidc::exchange_code(
        &provider,
        &discovery,
        &code,
        &redirect_uri,
        &handshake.pkce_verifier,
    )
    .await
    .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let id_token =
        tokens
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ApiError::BadRequest("token response has no id_token".into())
            })?;
    let jwks = oidc::jwks(&provider, &discovery)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let claims =
        oidc::validate_id_token(&provider, &jwks, id_token, &handshake.nonce)
            .map_err(|err| ApiError::BadRequest(err.to_string()))?;

    if let Some(link_user_id) = handshake.link_user_id {
        return link_identity(&state, &provider, &claims, link_user_id).await;
    }

    let account = match resolve_identity(&state, &provider, &claims).await {
        Ok(account) => account,
        Err(err) => {
            tracing::warn!(provider_id = %provider.id, error = %err, "console OIDC login rejected");
            let reason = match err {
                ApiError::Conflict(_) => "email_conflict",
                ApiError::Forbidden(_) => "not_linked",
                _ => "login_rejected",
            };
            return Ok(login_error(reason).into_response());
        },
    };

    let code_value = random_token();
    let now = Utc::now();
    console_oidc_code::ActiveModel {
        code_hash: Set(hash_token(&code_value)),
        user_id: Set(account.id),
        provider_id: Set(Some(provider.id)),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(CODE_TTL_SECONDS)),
        used_at: Set(None),
    }
    .insert(&state.db)
    .await?;

    let next = handshake.redirect_after;
    let target = format!(
        "/login/oidc/callback?code={}&next={}",
        urlencoding::encode(&code_value),
        urlencoding::encode(&next)
    );
    let mut response = Redirect::to(&target).into_response();
    let clear = state_cookie(&state, "", 0);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&clear)
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    );
    Ok(response)
}

async fn exchange(
    State(state): State<AppState>,
    connect_info: Option<axum::Extension<crate::tls::ConnInfo>>,
    headers: HeaderMap,
    Json(payload): Json<ExchangeRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let code_hash = hash_token(payload.code.trim());
    // Consume atomically: two tabs racing the same code must not both mint a
    // session. The UPDATE is the single serialisation point.
    let row = sea_orm::ConnectionTrait::query_one_raw(
        &state.db,
        sea_orm::Statement::from_sql_and_values(
            sea_orm::DbBackend::Postgres,
            "UPDATE console_oidc_codes SET used_at = now()              WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()              RETURNING user_id, provider_id",
            [code_hash.into()],
        ),
    )
    .await?
    .ok_or_else(|| {
        ApiError::Unauthorized("invalid or expired OIDC code".into())
            .with_code("auth.oidc_invalid_code")
    })?;
    let user_id: Uuid = row.try_get("", "user_id")?;
    let provider_id: Option<Uuid> = row.try_get("", "provider_id")?;
    let account = user::Entity::find_by_id(user_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| {
            ApiError::Unauthorized("account no longer exists".into())
        })?;
    if account.disabled {
        return Err(ApiError::Unauthorized("account is disabled".into()));
    }
    let db = state.db.clone();
    let login_user_id = account.id;
    let login_email = account.email.clone();
    tokio::spawn(async move {
        crate::notify::login_anomaly::record_login_with_method(
            &db,
            login_user_id,
            &login_email,
            &headers,
            connect_info.map(|info| info.0.peer_addr.ip()),
            false,
            Some("oidc"),
            provider_id,
        )
        .await;
    });
    Ok(Json(issue_tokens(&state, account)?))
}

/// Resolves the external identity to a console account, applying JIT and role
/// mappings only to OIDC-managed users.
async fn resolve_identity(
    state: &AppState,
    provider: &console_oidc_provider::Model,
    claims: &Value,
) -> Result<user::Model, ApiError> {
    let subject = oidc::claim_str(claims, "sub")
        .ok_or_else(|| ApiError::BadRequest("ID token has no sub".into()))?;
    let issuer = oidc::claim_str(claims, "iss")
        .ok_or_else(|| ApiError::BadRequest("ID token has no iss".into()))?;
    if issuer.trim_end_matches('/') != provider.issuer.trim_end_matches('/') {
        return Err(ApiError::BadRequest("ID token issuer mismatch".into()));
    }

    if let Some(identity) = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::ProviderId.eq(provider.id))
        .filter(console_user_identity::Column::Issuer.eq(issuer))
        .filter(console_user_identity::Column::Subject.eq(subject))
        .one(&state.db)
        .await?
    {
        let account = user::Entity::find_by_id(identity.user_id)
            .one(&state.db)
            .await?
            .ok_or_else(|| {
                ApiError::Unauthorized("account no longer exists".into())
            })?;
        if account.disabled {
            return Err(ApiError::Forbidden("account is disabled".into()));
        }
        let mut active_identity: console_user_identity::ActiveModel =
            identity.into();
        active_identity.last_login_at = Set(Some(Utc::now()));
        active_identity.update(&state.db).await?;

        if account.auth_source == auth_source::OIDC {
            let role = role_for_claims(state, provider.id, claims).await?;
            return sync_role(state, account, role).await;
        }
        return Ok(account);
    }

    if !provider.auto_provision {
        return Err(ApiError::Forbidden(
            "this external identity is not linked to a console account".into(),
        ));
    }
    let email = oidc::claim_str(claims, "email").ok_or_else(|| {
        ApiError::Forbidden("identity has no email claim".into())
    })?;
    if oidc::claim_bool(claims, "email_verified") != Some(true) {
        return Err(ApiError::Forbidden(
            "identity email is not verified".into(),
        ));
    }
    let email = normalise_email(email)?;
    let role = role_for_claims(state, provider.id, claims).await?;
    if user::Entity::find()
        .filter(user::Column::Email.eq(email.clone()))
        .one(&state.db)
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict(
            "a local account with this email already exists; link the identity explicitly"
                .into(),
        ));
    }
    let name = oidc::claim_str(claims, "name")
        .or_else(|| oidc::claim_str(claims, "preferred_username"))
        .map(|value| value.chars().take(100).collect::<String>());
    let password_sentinel = random_token();
    let password_hash =
        crate::auth::password::hash_password_offloaded(password_sentinel)
            .await
            .map_err(|err| ApiError::Internal(err.to_string()))?;
    let now = Utc::now();
    let user_id = Uuid::new_v4();
    let provider_id = provider.id;
    let account = state
        .db
        .transaction::<_, user::Model, ApiError>(|txn| {
            let email = email.clone();
            let name = name.clone();
            let role = role.clone();
            let password_hash = password_hash.clone();
            let issuer = issuer.to_string();
            let subject = subject.to_string();
            Box::pin(async move {
                let account = user::ActiveModel {
                    id: Set(user_id),
                    email: Set(email),
                    password_hash: Set(password_hash),
                    auth_source: Set(auth_source::OIDC.to_string()),
                    break_glass: Set(false),
                    name: Set(name),
                    role: Set(role),
                    disabled: Set(false),
                    must_change_password: Set(false),
                    token_version: Set(0),
                    created_at: Set(now),
                    updated_at: Set(now),
                }
                .insert(txn)
                .await?;
                console_user_identity::ActiveModel {
                    id: Set(Uuid::new_v4()),
                    user_id: Set(account.id),
                    provider_id: Set(provider_id),
                    issuer: Set(issuer),
                    subject: Set(subject),
                    email_at_link: Set(Some(account.email.clone())),
                    created_at: Set(now),
                    last_login_at: Set(Some(now)),
                }
                .insert(txn)
                .await?;
                Ok(account)
            })
        })
        .await
        .map_err(|err| match err {
            TransactionError::Connection(db) => ApiError::from(db),
            TransactionError::Transaction(api) => api,
        })?;
    tracing::info!(user_id = %account.id, provider_id = %provider.id, "console OIDC user auto-provisioned");
    Ok(account)
}

async fn role_for_claims(
    state: &AppState,
    provider_id: Uuid,
    claims: &Value,
) -> Result<String, ApiError> {
    let mappings = console_role_mapping::Entity::find()
        .filter(console_role_mapping::Column::ProviderId.eq(provider_id))
        .filter(console_role_mapping::Column::Enabled.eq(true))
        .order_by_asc(console_role_mapping::Column::Priority)
        .order_by_asc(console_role_mapping::Column::Id)
        .all(&state.db)
        .await?;
    for mapping in mappings {
        let Some(value) = oidc::claim_path(claims, &mapping.claim) else {
            continue;
        };
        let matched = match mapping.operator.as_str() {
            "exists" => true,
            "eq" => value_matches(value, &mapping.value),
            "contains" => value_contains(value, &mapping.value),
            "in" => {
                let candidate = value.as_str().unwrap_or_default();
                mapping
                    .value
                    .split(',')
                    .map(str::trim)
                    .any(|item| item == candidate)
            },
            _ => false,
        };
        if matched {
            return Ok(mapping.role);
        }
    }
    Err(ApiError::Forbidden(
        "no console role mapping matched this identity".into(),
    ))
}

fn value_matches(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(text) => text == expected,
        Value::Array(items) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|text| text == expected)),
        Value::Bool(flag) => flag.to_string() == expected,
        Value::Number(number) => number.to_string() == expected,
        _ => false,
    }
}

fn value_contains(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(text) => text.contains(expected),
        Value::Array(items) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|text| text == expected)),
        _ => false,
    }
}

async fn sync_role(
    state: &AppState,
    account: user::Model,
    mapped: String,
) -> Result<user::Model, ApiError> {
    if !role::is_valid(&mapped) {
        return Err(ApiError::Forbidden(
            "mapping selected an unknown role".into(),
        ));
    }
    if account.role == mapped {
        return Ok(account);
    }
    if account.role == role::ADMIN && !account.disabled {
        let other_admins = user::Entity::find()
            .filter(user::Column::Role.eq(role::ADMIN))
            .filter(user::Column::Disabled.eq(false))
            .filter(user::Column::Id.ne(account.id))
            .count(&state.db)
            .await?;
        if other_admins == 0 {
            return Err(ApiError::Forbidden(
                "the last enabled administrator cannot be demoted by an OIDC mapping"
                    .into(),
            ));
        }
    }
    let mut active: user::ActiveModel = account.into();
    active.role = Set(mapped);
    active.token_version = Set(active.token_version.unwrap() + 1);
    active.updated_at = Set(Utc::now());
    Ok(active.update(&state.db).await?)
}

/// Links an external identity to an existing local account. The caller is the
/// admin who started the flow; the state row carries that account's id.
async fn link_identity(
    state: &AppState,
    provider: &console_oidc_provider::Model,
    claims: &Value,
    user_id: Uuid,
) -> Result<Response, ApiError> {
    let subject = oidc::claim_str(claims, "sub")
        .ok_or_else(|| ApiError::BadRequest("ID token has no sub".into()))?;
    let issuer = oidc::claim_str(claims, "iss")
        .ok_or_else(|| ApiError::BadRequest("ID token has no iss".into()))?;
    let account = user::Entity::find_by_id(user_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
    if account.auth_source != auth_source::LOCAL {
        return Err(ApiError::BadRequest(
            "only local accounts can be linked this way".into(),
        ));
    }
    let existing = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::ProviderId.eq(provider.id))
        .filter(console_user_identity::Column::Issuer.eq(issuer))
        .filter(console_user_identity::Column::Subject.eq(subject))
        .one(&state.db)
        .await?;
    if existing.is_some() {
        return Err(ApiError::Conflict(
            "this external identity is already linked".into(),
        ));
    }
    let duplicate = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::UserId.eq(user_id))
        .filter(console_user_identity::Column::ProviderId.eq(provider.id))
        .one(&state.db)
        .await?;
    if duplicate.is_some() {
        return Err(ApiError::Conflict(
            "this account already has an identity for this provider".into(),
        ));
    }
    let now = Utc::now();
    console_user_identity::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(user_id),
        provider_id: Set(provider.id),
        issuer: Set(issuer.to_string()),
        subject: Set(subject.to_string()),
        email_at_link: Set(oidc::claim_str(claims, "email").map(str::to_string)),
        created_at: Set(now),
        last_login_at: Set(None),
    }
    .insert(&state.db)
    .await?;
    tracing::info!(user_id = %user_id, provider_id = %provider.id, "console OIDC identity linked");
    let mut response =
        Redirect::to("/admin-auth?tab=users&linked=1").into_response();
    let clear = state_cookie(state, "", 0);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&clear)
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    );
    Ok(response)
}

/// Builds the authorization URL for an explicit link. Used by the admin API.
pub async fn start_link(
    state: &AppState,
    provider: &console_oidc_provider::Model,
    user_id: Uuid,
) -> Result<String, ApiError> {
    let discovery = oidc::discover(provider)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let redirect_uri = callback_url(state, provider.id)?;
    let state_value = random_token();
    let nonce = random_token();
    let verifier = random_token();
    let now = Utc::now();
    console_oidc_state::ActiveModel {
        state_hash: Set(hash_token(&state_value)),
        provider_id: Set(provider.id),
        nonce: Set(nonce.clone()),
        pkce_verifier: Set(verifier.clone()),
        redirect_after: Set("/admin-auth?tab=users".into()),
        link_user_id: Set(Some(user_id)),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(STATE_TTL_SECONDS)),
    }
    .insert(&state.db)
    .await?;
    let scopes: Vec<String> =
        serde_json::from_value(provider.scopes.clone())
            .map_err(|err| ApiError::Internal(err.to_string()))?;
    let mut url = url::Url::parse(&discovery.authorization_endpoint)
        .map_err(|err| ApiError::Internal(err.to_string()))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs
            .append_pair("response_type", "code")
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", &state_value)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256");
    }
    // The link flow uses the same callback but needs the state cookie set by
    // the browser. The admin UI opens this URL in the current tab; the cookie
    // is set by a tiny redirect endpoint, so return the URL plus a Set-Cookie
    // wrapper through the caller.
    Ok(url.to_string())
}

#[derive(Debug, Serialize)]
pub struct LinkStartView {
    pub url: String,
}

/// Sets the state cookie for a link flow and returns the authorization URL as
/// JSON. The SPA navigates to it after the fetch completes, which keeps the
/// admin bearer token out of the URL.
pub async fn start_link_response(
    state: &AppState,
    provider: &console_oidc_provider::Model,
    user_id: Uuid,
) -> Result<Response, ApiError> {
    let url = start_link(state, provider, user_id).await?;
    let state_value = url
        .parse::<url::Url>()
        .ok()
        .and_then(|url| {
            url.query_pairs()
                .find(|(key, _)| key == "state")
                .map(|(_, value)| value.to_string())
        })
        .ok_or_else(|| ApiError::Internal("link URL has no state".into()))?;
    let mut response = Json(LinkStartView { url }).into_response();
    let cookie = state_cookie(state, &state_value, STATE_TTL_SECONDS);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie)
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    );
    Ok(response)
}

/// Marks an unused code as consumed inside a transaction. Public only for
/// tests; the handler uses the row update above.
#[allow(dead_code)]
pub async fn consume_code(
    state: &AppState,
    code: &str,
) -> Result<Option<Uuid>, ApiError> {
    let hash = hash_token(code);
    let row = console_oidc_code::Entity::find_by_id(hash)
        .one(&state.db)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.used_at.is_some() || row.expires_at < Utc::now() {
        return Ok(None);
    }
    let user_id = row.user_id;
    let mut active: console_oidc_code::ActiveModel = row.into();
    active.used_at = Set(Some(Utc::now()));
    active.update(&state.db).await?;
    Ok(Some(user_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn next_paths_cannot_become_an_open_redirect() {
        assert_eq!(safe_next(None), "/dashboard");
        assert_eq!(safe_next(Some("/sites")), "/sites");
        assert_eq!(safe_next(Some("//evil.example")), "/dashboard");
        assert_eq!(safe_next(Some("https://evil.example")), "/dashboard");
        assert_eq!(safe_next(Some("/login?next=/sites")), "/dashboard");
    }

    #[test]
    fn mapping_operators_handle_strings_and_arrays() {
        let value = json!(["admins", "ops"]);
        assert!(value_matches(&value, "admins"));
        assert!(!value_matches(&value, "dev"));
        assert!(value_contains(&value, "ops"));
        assert!(value_matches(&json!("admins"), "admins"));
        assert!(value_contains(&json!("team-admins"), "admins"));
    }

    #[test]
    fn state_hashes_are_stable_and_hex() {
        let hash = hash_token("state-value");
        assert_eq!(hash, hash_token("state-value"));
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(hash, hash_token("other"));
    }

    #[test]
    fn pkce_challenge_is_base64url_without_padding() {
        let challenge = pkce_challenge("verifier");
        assert!(!challenge.contains('='));
        assert!(!challenge.contains('+'));
        assert!(!challenge.contains('/'));
    }
}
