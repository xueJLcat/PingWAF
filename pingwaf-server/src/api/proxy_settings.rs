//! Deployment-wide request-body cap for generated proxy locations.
//!
//! The data plane used to hard-code `client_max_body_size = "16MB"` on every
//! generated location. That made the cap invisible and impossible to tune for
//! an origin that accepts larger uploads. The value now lives in the generic
//! `instance_settings` table, rides in every `RuleBundle`, and is applied only
//! to locations that do not carry a per-location cap of their own.
//!
//! `0` means unlimited. The default stays 16 MB so an upgrade does not change
//! the body limit of an existing deployment.

use std::str::FromStr;

use axum::extract::State;
use axum::routing::get;
use axum::Json;
use axum::Router;
use bytesize::ByteSize;
use chrono::Utc;
use sea_orm::sea_query::OnConflict;
use sea_orm::EntityTrait;
use sea_orm::Set;
use serde::{Deserialize, Serialize};

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::grpc::notify_all_config_changed;
use crate::models::instance_setting;

pub(crate) const SETTINGS_KEY: &str = "proxy.client_max_body_size";
const DEFAULT_SIZE: &str = "16MB";
/// A typo like `1TB` must not become an accidental denial of service.
const MAX_BYTES: u64 = 1 << 40;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxySettings {
    /// Size string accepted by `bytesize`, e.g. `16MB`; `0` means unlimited.
    pub client_max_body_size: String,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            client_max_body_size: DEFAULT_SIZE.to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateProxySettingsRequest {
    pub client_max_body_size: String,
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/settings/proxy", get(show).put(update))
}

async fn show(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<ProxySettings>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    Ok(Json(load(&state.db).await?))
}

async fn update(
    State(state): State<AppState>,
    current: AuthUser,
    Json(payload): Json<UpdateProxySettingsRequest>,
) -> Result<Json<ProxySettings>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let normalized = normalize_size(&payload.client_max_body_size)?;

    let tx = crate::config_history::begin_global_change(&state.db).await?;
    let setting = ProxySettings { client_max_body_size: normalized.clone() };
    let row = instance_setting::ActiveModel {
        key: Set(SETTINGS_KEY.to_string()),
        value: Set(serde_json::to_string(&setting).map_err(ApiError::internal)?),
        updated_at: Set(Utc::now()),
    };
    instance_setting::Entity::insert(row)
        .on_conflict(OnConflict::column(instance_setting::Column::Key)
            .update_columns([instance_setting::Column::Value, instance_setting::Column::UpdatedAt])
            .to_owned())
        .exec_without_returning(&tx).await?;
    crate::config_history::commit_global_change(tx, &current.email).await?;

    tracing::info!(
        actor = %current.id,
        client_max_body_size = %normalized,
        "proxy body limit updated"
    );
    notify_all_config_changed(&state, None).await;

    Ok(Json(ProxySettings {
        client_max_body_size: normalized,
    }))
}

/// Parses and normalises an operator-entered size. `0` is the only spelling
/// for unlimited; other zero-valued forms are normalised to it.
pub fn normalize_size(raw: &str) -> Result<String, ApiError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(ApiError::BadRequest(
            "client_max_body_size is required".to_string(),
        ));
    }
    let size = ByteSize::from_str(value).map_err(|_| {
        ApiError::BadRequest(
            "client_max_body_size must be a size such as 16MB, or 0 for unlimited"
                .to_string(),
        )
    })?;
    let bytes = size.as_u64();
    if bytes > MAX_BYTES {
        return Err(ApiError::BadRequest(
            "client_max_body_size must not exceed 1TB".to_string(),
        ));
    }
    if bytes == 0 {
        return Ok("0".to_string());
    }
    // Keep the operator's spelling (16MB, 1GiB, …) rather than rounding it
    // through an integer. The data plane receives the exact byte count.
    Ok(value.to_string())
}

/// Read the deployment setting within the caller's transaction.
pub async fn load(db: &impl sea_orm::ConnectionTrait) -> Result<ProxySettings, sea_orm::DbErr> {
    let row = instance_setting::Entity::find_by_id(SETTINGS_KEY).one(db).await?;
    Ok(row.and_then(|r| serde_json::from_str(&r.value).ok()).unwrap_or_default())
}

pub async fn load_bytes(db: &impl sea_orm::ConnectionTrait) -> Result<u64, sea_orm::DbErr> {
    let setting = load(db).await?;
    Ok(ByteSize::from_str(&setting.client_max_body_size)
        .map(|size| size.as_u64())
        .unwrap_or_else(|_| ByteSize::mb(16).as_u64()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_sixteen_megabytes() {
        assert_eq!(ProxySettings::default().client_max_body_size, "16MB");
        assert_eq!(ByteSize::from_str("16MB").unwrap().as_u64(), 16_000_000);
    }

    #[test]
    fn zero_is_the_only_unlimited_spelling() {
        assert_eq!(normalize_size("0").unwrap(), "0");
        assert_eq!(normalize_size("0MB").unwrap(), "0");
        assert_eq!(normalize_size(" 8MB ").unwrap(), "8MB");
        assert!(normalize_size("").is_err());
        assert!(normalize_size("large").is_err());
        assert!(normalize_size("2TB").is_err());
    }
}
