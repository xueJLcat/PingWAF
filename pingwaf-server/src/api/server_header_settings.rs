//! Deployment-wide response Server header policy.
//!
//! Stored in the generic instance_settings table, so this setting needs no
//! schema migration. Every config sync carries it to all connected agents.

use axum::extract::State;
use axum::routing::get;
use axum::Json;
use axum::Router;
use chrono::Utc;
use sea_orm::{EntityTrait, Set};
use serde::{Deserialize, Serialize};

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::grpc::notify_all_config_changed;
use crate::models::instance_setting;

pub(crate) const SETTINGS_KEY: &str = "response.server_header";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHeaderSetting {
    /// default, custom, or hidden.
    pub mode: String,
    /// Used only when mode is custom.
    pub value: String,
}

impl Default for ServerHeaderSetting {
    fn default() -> Self {
        Self {
            mode: "default".to_string(),
            value: String::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateServerHeaderRequest {
    pub mode: String,
    #[serde(default)]
    pub value: String,
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/settings/server-header", get(show).put(update))
}

async fn show(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<ServerHeaderSetting>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    Ok(Json(load(&state.db).await?))
}

async fn update(
    State(state): State<AppState>,
    current: AuthUser,
    Json(payload): Json<UpdateServerHeaderRequest>,
) -> Result<Json<ServerHeaderSetting>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let setting = match payload.mode.as_str() {
        "default" => ServerHeaderSetting::default(),
        "hidden" => ServerHeaderSetting {
            mode: "hidden".to_string(),
            value: String::new(),
        },
        "custom" => {
            let value = payload.value.trim().to_string();
            if value.is_empty()
                || value.len() > 256
                || axum::http::HeaderValue::from_str(&value).is_err()
            {
                return Err(ApiError::BadRequest(
                    "custom Server header must be 1-256 bytes and contain valid HTTP header characters".to_string(),
                ));
            }
            ServerHeaderSetting {
                mode: "custom".to_string(),
                value,
            }
        },
        _ => {
            return Err(ApiError::BadRequest(
                "mode must be default, custom, or hidden".to_string(),
            ));
        },
    };

    use sea_orm::sea_query::OnConflict;
    let tx = crate::config_history::begin_global_change(&state.db).await?;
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
        mode = %setting.mode,
        "global Server header setting updated"
    );
    notify_all_config_changed(&state, None).await;
    Ok(Json(setting))
}

pub async fn load(
    db: &sea_orm::DatabaseConnection,
) -> Result<ServerHeaderSetting, ApiError> {
    let policy = read_policy(db).await?;
    Ok(ServerHeaderSetting { mode: policy.mode, value: policy.value })
}

/// Read from the caller's snapshot without inserting defaults during sync.
pub(crate) async fn read_policy(
    db: &impl sea_orm::ConnectionTrait,
) -> Result<pingwaf_proto::ServerHeaderConfig, sea_orm::DbErr> {
    let row = instance_setting::Entity::find_by_id(SETTINGS_KEY).one(db).await?;
    let policy: ServerHeaderSetting = match row {
        Some(row) => serde_json::from_str(&row.value).unwrap_or_default(),
        None => ServerHeaderSetting::default(),
    };
    Ok(pingwaf_proto::ServerHeaderConfig { mode: policy.mode, value: policy.value })
}
