//! Tag vocabulary for the agent and site editors.
//!
//! Tags are free-form on the wire but typed by hand in two places (the agent
//! editor and the site's delivery scope). This endpoint aggregates the distinct
//! values with counts so the console can offer suggestions instead of letting a
//! typo create a cluster nobody belongs to.

use std::collections::BTreeMap;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde::Serialize;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::models::{agent, api_key, site};

#[derive(Debug, Serialize)]
pub struct TagSummary {
    pub tag: String,
    /// Agents carrying the tag, within the caller's visibility.
    pub agent_count: usize,
    /// Sites targeting the tag, within the caller's visibility.
    pub site_count: usize,
}

#[derive(Debug, Serialize)]
pub struct TagList {
    pub items: Vec<TagSummary>,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/tags", get(list_tags))
}

/// `GET /api/v1/tags` — the tag vocabulary with agent/site counts.
async fn list_tags(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<TagList>, ApiError> {
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    // Agents: an admin sees the fleet, a user sees the nodes of their keys.
    let agent_filter = if current.is_admin() {
        None
    } else {
        let key_ids: Vec<uuid::Uuid> = api_key::Entity::find()
            .filter(api_key::Column::UserId.eq(current.id))
            .all(&state.db)
            .await?
            .into_iter()
            .map(|key| key.id)
            .collect();
        Some(key_ids)
    };
    let mut agent_query = agent::Entity::find();
    if let Some(key_ids) = &agent_filter {
        agent_query =
            agent_query.filter(agent::Column::ApiKeyId.is_in(key_ids.clone()));
    }
    for row in agent_query.all(&state.db).await? {
        for tag in row.tags {
            counts.entry(tag).or_default().0 += 1;
        }
    }

    // Sites: admins see every site, everyone else their own.
    let mut site_query = site::Entity::find();
    if !current.is_admin() {
        site_query = site_query.filter(site::Column::UserId.eq(current.id));
    }
    for row in site_query.all(&state.db).await? {
        for tag in row.target_tags {
            counts.entry(tag).or_default().1 += 1;
        }
    }

    let items = counts
        .into_iter()
        .map(|(tag, (agent_count, site_count))| TagSummary {
            tag,
            agent_count,
            site_count,
        })
        .collect();
    Ok(Json(TagList { items }))
}
