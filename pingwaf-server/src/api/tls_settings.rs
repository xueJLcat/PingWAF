//! Deployment-wide TLS defaults: the downstream/upstream post-quantum
//! policy.
//!
//! The upstream value rides in every `RuleBundle`, so saving here pushes it
//! to the agents immediately; a pool with `pq_mode = inherit` follows it.
//! The downstream value is the default for a site that has not chosen its
//! own `site_ssl.pq_mode`.

use axum::extract::State;
use axum::routing::get;
use axum::Json;
use axum::Router;
use chrono::Utc;
use sea_orm::ActiveModelTrait;
use sea_orm::ConnectionTrait;
use sea_orm::DbErr;
use sea_orm::EntityTrait;
use sea_orm::Set;
use serde::Deserialize;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::grpc::notify_all_config_changed;
use crate::models::pq_mode;
use crate::models::tls_settings;

/// Primary key of the single row.
const SETTINGS_ID: i32 = 1;

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/settings/tls", get(show).put(update))
}

#[derive(Debug, Deserialize)]
pub struct UpdateTlsSettingsRequest {
    /// Default downstream policy (`prefer`, `require` or `off`).
    #[serde(default)]
    pub downstream_pq_mode: Option<String>,
    /// Policy followed by `inherit` origin pools (`prefer`, `require` or
    /// `off`).
    #[serde(default)]
    pub upstream_pq_mode: Option<String>,
}

/// A read must not write configuration or invalidate a pending restore preview.
pub(crate) async fn load<C: ConnectionTrait>(
    db: &C,
) -> Result<tls_settings::Model, DbErr> {
    if let Some(row) = tls_settings::Entity::find_by_id(SETTINGS_ID)
        .one(db)
        .await?
    {
        return Ok(row);
    }
    Ok(tls_settings::Model {
        id: SETTINGS_ID,
        downstream_pq_mode: pq_mode::PREFER.to_string(),
        upstream_pq_mode: pq_mode::PREFER.to_string(),
        updated_at: chrono::DateTime::UNIX_EPOCH,
    })
}

fn validate(value: &str) -> Result<String, ApiError> {
    let value = value.trim().to_ascii_lowercase();
    if pq_mode::is_valid(&value) {
        Ok(value)
    } else {
        Err(ApiError::BadRequest(format!(
            "pq_mode '{value}' is invalid; expected {}",
            pq_mode::ALL.join(", ")
        )))
    }
}

/// `GET /api/v1/settings/tls` — administrators only.
async fn show(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<tls_settings::Model>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    Ok(Json(load(&state.db).await?))
}

/// `PUT /api/v1/settings/tls` — administrators only.
async fn update(
    State(state): State<AppState>,
    current: AuthUser,
    Json(payload): Json<UpdateTlsSettingsRequest>,
) -> Result<Json<tls_settings::Model>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;

    let downstream = payload
        .downstream_pq_mode
        .as_deref()
        .map(validate)
        .transpose()?;
    let upstream = payload
        .upstream_pq_mode
        .as_deref()
        .map(validate)
        .transpose()?;
    if downstream.is_none() && upstream.is_none() {
        return Err(ApiError::BadRequest(
            "provide downstream_pq_mode or upstream_pq_mode".to_string(),
        ));
    }

    let txn = crate::config_history::begin_global_change(&state.db).await?;
    // The migration seeds this row. Also support a deliberately empty restored table.
    txn.execute_unprepared("INSERT INTO tls_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING").await?;
    let row = load(&txn).await?;
    let mut active: tls_settings::ActiveModel = row.into();
    if let Some(value) = downstream {
        active.downstream_pq_mode = Set(value);
    }
    if let Some(value) = upstream {
        active.upstream_pq_mode = Set(value);
    }
    active.updated_at = Set(Utc::now());

    let updated = active.update(&txn).await?;
    crate::config_history::commit_global_change(txn, &current.email).await?;
    tracing::info!(
        actor = %current.id,
        downstream = %updated.downstream_pq_mode,
        upstream = %updated.upstream_pq_mode,
        "tls settings updated"
    );

    notify_all_config_changed(&state, Some(&current.email)).await;
    Ok(Json(updated))
}

#[cfg(test)]
mod tests {
    use super::validate;

    #[test]
    fn pq_mode_validation_accepts_the_three_modes() {
        assert_eq!(validate(" Prefer ").unwrap(), "prefer");
        assert_eq!(validate("require").unwrap(), "require");
        assert_eq!(validate("off").unwrap(), "off");
        // `inherit` is a pool-level value; the deployment default must be
        // concrete.
        assert!(validate("inherit").is_err());
        assert!(validate("bogus").is_err());
    }
}
