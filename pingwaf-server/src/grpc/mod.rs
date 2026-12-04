//! gRPC control plane service, agent registry and configuration builder.
//!
//! This module exposes three submodules:
//! - [`config`] — builds protocol messages from database rows
//! - [`control_plane`] — implements the `ControlPlane` gRPC service
//! - [`registry`] — in-memory map of live agent heartbeat streams
//!
//! The key integration point for the REST API is [`notify_config_changed`], which
//! pushes a fresh `SiteConfig` to every agent that serves the changed site.

pub mod cache_status;
pub mod config;
pub mod control_plane;
mod managed;
pub(crate) use managed::{
    static_site_revision,
    current_session,
    check_agent_site, check_assigned_ingress, check_site_ingress, check_large_site_targets,
    node_summaries, NodeSummary, node_site_entries, NodeSiteEntries, ingress_agent_options, deployment_summaries, EntrySummary, site_deployment, IngressAgentOption, SiteDeployment,
};
pub mod registry;
pub mod tunnel_registry;
pub mod visitor_auth;

pub use cache_status::{CacheStatusRegistry, SiteCacheStatus};
pub use control_plane::ControlPlaneService;
pub use registry::{
    AgentRegistry, ConfigDrift, ConnectedAgent, ManualSyncReceipt, COMMAND_CHANNEL_CAPACITY,
};
pub(crate) use registry::ManualDelivery;
pub use tunnel_registry::TUNNEL_CONNECTORS;

use pingwaf_proto::control_plane::{
    server_command::Payload, ServerCommand, SiteConfig, UpdateSiteCommand,
};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DbErr, EntityTrait, QueryFilter, QuerySelect,
};
use std::collections::HashMap;
use uuid::Uuid;

use crate::api::agents::command_type;
use crate::api::state::AppState;
#[cfg(test)]
use crate::config_history::VersionScope;
use crate::grpc::config::{
    build_site_config, now_timestamp,
};
use crate::models::{agent, site};

/// Whether a site belongs to an agent's visible set.
///
/// A site with `target_tags` is delivered by tag match alone: the agent's
/// `site_scope` / `agent_sites` assignment is ignored, because the tags are
/// the explicit "this site runs on that cluster" declaration — otherwise
/// every new edge would need the site assigned to it by hand. A site without
/// target tags keeps the legacy scope decision (`scope_allows`).
pub(crate) fn site_is_visible(
    target_tags: &[String],
    agent_tags: &[String],
    scope_allows: bool,
) -> bool {
    if target_tags.is_empty() {
        return scope_allows;
    }
    target_tags
        .iter()
        .any(|tag| agent_tags.iter().any(|agent_tag| agent_tag == tag))
}

/// The sites an agent serves: its binding when it has one, otherwise every
/// site owned by its API key's user. Mirrors the gRPC `visible_sites`, and is
/// what an `UpdateSite` payload must carry — the agent applies the payload
/// authoritatively, dropping any cached site the payload does not list.
///
/// A site's `target_tags` outrank the agent's scope: see [`site_is_visible`].
pub(crate) async fn agent_visible_site_ids<C>(
    db: &C,
    agent_row: &agent::Model,
) -> Result<Vec<Uuid>, DbErr>
where
    C: sea_orm::ConnectionTrait,
{
    agent_site_query(agent_row).select_only().column(site::Column::Id)
        .into_tuple::<Uuid>().all(db).await
}

/// The binding and the owning API key must agree in the same database read.
pub(crate) fn agent_site_query(row: &agent::Model) -> sea_orm::Select<site::Entity> {
    site::Entity::find().filter(sea_orm::sea_query::Expr::cust_with_values(
        "sites.id IN (SELECT site_id FROM site_delivery_nodes WHERE agent_id=$1)", [row.id]))
}

/// Removes ACME issuance material from a bundle an agent must not use to
/// issue.
///
/// A consumer keeps `cert_pem`/`key_pem` and serves TLS, but it never receives
/// the site's DNS provider credentials (`acme_dns_config`) and never starts an
/// order. The embedded all-in-one issuer keeps the full bundle.
pub(crate) fn scope_acme_for_agent(
    config: &mut SiteConfig,
    agent_id: Uuid,
    acme_issuer: bool,
    version: Option<&str>,
) {
    scope_acme_sites(config.sites.iter_mut(), agent_id, acme_issuer, version);
    config.config_hash.clear();
    config.config_hash = config::fingerprint(config);
}

fn scope_acme_sites<'a>(sites: impl Iterator<Item = &'a mut pingwaf_proto::control_plane::Site>, agent_id: Uuid, acme_issuer: bool, version: Option<&str>) {
    let pq_wire = agent_uses_pq_ssl_wire(version);
    let agent_id = agent_id.to_string();
    for site in sites {
        let Some(rules) = site.rules.as_mut() else { continue };
        if let Some(ssl) = rules.ssl.as_mut() {
            ssl.set_pq_wire(pq_wire);
            scope_ssl_for_agent(ssl, &agent_id, acme_issuer);
            rules.config_hash.clear();
            rules.config_hash = config::fingerprint(rules);
        }
    }
}

fn scope_ssl_for_agent(ssl: &mut pingwaf_proto::control_plane::SslConfig, agent_id: &str, acme_issuer: bool) {
    // A per-certificate designation wins over the agent-level flag: only
    // the named agent may issue that certificate. Without one, the agent
    // must be marked as an issuer.
    let designated = ssl.acme_issuer_agent_id.trim();
    let allowed = if designated.is_empty() {
        acme_issuer
    } else {
        designated == agent_id
    };
    if allowed {
        return;
    }
    if ssl.acme_enabled && ssl.cert_pem.trim().is_empty() {
        tracing::warn!(%agent_id, certificate_id = %ssl.certificate_id,
            "consumer has no TLS certificate to serve while issuance is pending");
    }
    ssl.acme_enabled = false;
    ssl.acme_email.clear();
    ssl.acme_challenge_type = 0;
    ssl.acme_dns_provider.clear();
    ssl.acme_dns_config.clear();
}

fn agent_uses_pq_ssl_wire(version: Option<&str>) -> bool {
    version.is_some_and(|reported| crate::api::capabilities::version_supports(reported, "0.33.21"))
}

/// Whether an agent understands the compact IP-group bundle
/// (`SiteConfig.ip_groups` + `RuleBundle.ip_group_keys`).
pub(crate) fn agent_wants_compact_ip_groups(version: Option<&str>) -> bool {
    version.is_some_and(|version| {
        crate::api::capabilities::version_supports(
            version,
            crate::api::capabilities::MIN_AGENT_COMPACT_IP_GROUPS,
        )
    })

}

/// The command that replaces an agent's configuration with `site_config`.
fn update_site_command(site_config: SiteConfig) -> ServerCommand {
    ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        r#type: command_type::UPDATE_SITE,
        issued_at: now_timestamp(),
        payload: Some(Payload::UpdateSite(UpdateSiteCommand {
            site_config: Some(site_config),
        })),
    }
}

/// Pushes one agent the configuration it should be running, built fresh.
///
/// This is the repair for a push that never arrived: the heartbeat handler
/// calls it when an agent keeps reporting a `config_hash` other than the one
/// last issued to it (see [`AgentRegistry::observe_config_hash`]). Returns
/// whether the command entered a live stream; `Ok(false)` also covers an agent
/// whose row is gone.
pub(crate) async fn repush_agent_config(
    db: &DatabaseConnection,
    registry: &AgentRegistry,
    agent_id: Uuid,
) -> Result<bool, DbErr> {
    if let Some(delivered) = registry.hint_managed_config(&agent_id).await {
        return Ok(delivered);
    }
    let Some(row) = agent::Entity::find_by_id(agent_id).one(db).await? else {
        return Ok(false);
    };
    let command = legacy_agent_command(db, &row).await?;
    Ok(registry
        .send_command(&agent_id, command)
        .await)
}

async fn legacy_agent_command(db: &DatabaseConnection, row: &agent::Model) -> Result<ServerCommand, DbErr> {
    let visible = agent_visible_site_ids(db, row).await?;
    let mut config = build_site_config(db, Some(&visible), agent_wants_compact_ip_groups(row.version.as_deref())).await?;
    scope_acme_for_agent(&mut config, row.id, row.acme_issuer, row.version.as_deref());
    Ok(update_site_command(config))
}

pub(crate) async fn manual_agent_sync(state: &AppState, row: &agent::Model) -> Result<ManualDelivery, DbErr> {
    match state.agents.manual_delivery(row.id, None).await {
        ManualDelivery::BuildLegacy(stream) => {
            let command = legacy_agent_command(&state.db, row).await?;
            Ok(state.agents.manual_delivery(row.id, Some((stream, command))).await)
        },
        result => Ok(result),
    }
}

/// Notifies every connected agent that the configuration for `site_id` changed.
///
/// This is a best-effort operation: it logs failures but never propagates them
/// to the caller. The REST API handler has already committed the change; a push
/// that does not arrive is repaired from the heartbeat, which reports the hash
/// the agent runs — one that stays behind the hash issued here gets the
/// configuration pushed again (see [`repush_agent_config`]). Managed streams
/// get only a pull hint; this queue cannot advance their applied generation.
///
/// The writer records any restorable changes before committing.
pub async fn notify_config_changed(
    state: &AppState,
    site_id: Uuid,
    actor: Option<&str>,
) {
    notify_config_changed_for(&state.db, &state.agents, site_id, actor).await;
}

/// The same push, for callers that hold the database and registry directly
/// (the gRPC plane has no REST `AppState`).
pub(crate) async fn notify_config_changed_for(
    db: &DatabaseConnection,
    registry: &AgentRegistry,
    site_id: Uuid,
    _actor: Option<&str>,
) {
    // Deliver to every agent that serves this site: agents bound to it, and
    // unbound agents of the owning user (they run all of the owner's sites).
    let agents = match agent::Entity::find().all(db).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(%site_id, error = %err, "failed to list agents for config push");
            return;
        },
    };

    let mut delivered = 0usize;
    for row in &agents {
        let visible = match agent_visible_site_ids(db, row).await {
            Ok(visible) if visible.contains(&site_id) => visible,
            Ok(_) => continue,
            Err(err) => {
                tracing::warn!(agent_id = %row.id, %site_id, error = %err, "failed to resolve the sites of an agent");
                continue;
            },
        };
        if let Some(hinted) = registry.hint_managed_config(&row.id).await {
            delivered += usize::from(hinted);
            continue;
        }
        // Even for a single binding use the legacy builder: moving the site
        // to custom ingress must send an empty replacement, not its history.
        let mut payload = match build_site_config(db, Some(&visible), agent_wants_compact_ip_groups(row.version.as_deref())).await {
            Ok(payload) => payload,
            Err(err) => {
                tracing::warn!(
                    agent_id = %row.id,
                    %site_id,
                    error = %err,
                    "failed to build the config payload for an agent"
                );
                continue;
            },
        };
        scope_acme_for_agent(&mut payload, row.id, row.acme_issuer, row.version.as_deref());
        let command = update_site_command(payload);
        if registry.send_command(&row.id, command).await {
            delivered += 1;
        }
    }

    if delivered == 0 {
        // A skipped push leaves the edge running stale configuration — an
        // agent-side task (like ACME issuance) that depends on this config
        // then never fires and the dashboard shows a wedged state. Surface
        // it loudly instead of at debug: this exact silence used to hide
        // agents auto-bound to a single site never learning about later
        // ones.
        tracing::warn!(
            %site_id,
            total = agents.len(),
            "no agent served this site, config change was not pushed — it \
             stays in the database until an agent syncs it"
        );
    } else {
        tracing::info!(
            %site_id,
            total = agents.len(),
            delivered,
            "config change pushed to agents"
        );
    }
}

/// Pushes a committed configuration change. Global settings history is
/// captured alongside the mutation; unrelated broadcasts create no version.
pub async fn notify_all_config_changed(state: &AppState, actor: Option<&str>) {
    let delivered = push_config_to_all(&state.db, &state.agents).await;
    tracing::info!(actor, delivered, "global config change pushed to agents");
}

/// Pushes the current configuration to every registered agent.
///
/// Used by the gRPC pairing path, which has no `AppState` to hand to
/// [`notify_all_config_changed`]. No configuration version is recorded: pairing
/// changes no site, it only changes the tunnel policy a bundle carries.
pub async fn push_config_to_all(
    db: &DatabaseConnection,
    registry: &AgentRegistry,
) -> usize {
    let agents = match agent::Entity::find().all(db).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(error = %err, "failed to list agents for config push");
            return 0;
        },
    };
    let mut bundle_cache: HashMap<(Vec<Uuid>, bool), SiteConfig> =
        HashMap::new();
    let mut delivered = 0usize;
    for row in &agents {
        let visible = match agent_visible_site_ids(db, row).await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::warn!(
                    agent_id = %row.id,
                    error = %err,
                    "failed to resolve the sites of an agent"
                );
                continue;
            },
        };
        if push_visible_bundle(db, registry, row, &visible, &mut bundle_cache)
            .await
        {
            delivered += 1;
        }
    }
    delivered
}

/// Pushes one connector's current policy, or a revocation, over its control
/// stream. Returns whether a live stream received it.
pub async fn notify_tunnel_connectors(
    db: &DatabaseConnection,
    tunnel_id: Uuid,
    revoked: Option<String>,
) -> bool {
    use pingwaf_proto::control_plane::{
        tunnel_connector_command, TunnelConnectorCommand,
        TunnelConnectorRevoked,
    };
    let command = match revoked {
        Some(message) => TunnelConnectorCommand {
            kind: Some(tunnel_connector_command::Kind::Revoked(
                TunnelConnectorRevoked { message },
            )),
        },
        None => {
            match crate::tunnel_policy::connector_config(db, tunnel_id).await {
                Ok(Some(config)) => TunnelConnectorCommand {
                    kind: Some(tunnel_connector_command::Kind::Config(config)),
                },
                Ok(None) => TunnelConnectorCommand {
                    kind: Some(tunnel_connector_command::Kind::Revoked(
                        TunnelConnectorRevoked {
                            message: "the tunnel was deleted".to_string(),
                        },
                    )),
                },
                Err(err) => {
                    tracing::warn!(%tunnel_id, error = %err, "failed to build the tunnel policy");
                    return false;
                },
            }
        },
    };
    TUNNEL_CONNECTORS.push(tunnel_id, command).await
}

/// Pushes the current policy to every connected connector (global settings
/// changed, ingress list changed).
pub async fn notify_all_tunnel_connectors(db: &DatabaseConnection) {
    let online: Vec<Uuid> =
        TUNNEL_CONNECTORS.online().await.keys().copied().collect();
    for tunnel_id in online {
        notify_tunnel_connectors(db, tunnel_id, None).await;
    }
}

/// Sends one agent the authoritative bundle of the sites it serves.
///
/// An empty visibility set is meaningful too: once an agent's last site is
/// gone it needs the empty bundle rather than silence, or it keeps serving the
/// deleted site. Returns whether the command reached a live stream.
async fn push_visible_bundle(
    db: &DatabaseConnection,
    registry: &AgentRegistry,
    row: &agent::Model,
    visible: &[Uuid],
    bundle_cache: &mut HashMap<(Vec<Uuid>, bool), SiteConfig>,
) -> bool {
    if let Some(delivered) = registry.hint_managed_config(&row.id).await {
        return delivered;
    }
    let compact = agent_wants_compact_ip_groups(row.version.as_deref());
    let cache_key = (visible.to_vec(), compact);
    let mut payload = match bundle_cache.get(&cache_key) {
        Some(config) => config.clone(),
        None => {
            let config =
                match build_site_config(db, Some(visible), compact).await {
                    Ok(config) => config,
                    Err(err) => {
                        tracing::warn!(
                            agent_id = %row.id,
                            error = %err,
                            "failed to build the config payload for an agent"
                        );
                        return false;
                    },
                };
            bundle_cache.insert(cache_key, config.clone());
            config
        },
    };
    scope_acme_for_agent(&mut payload, row.id, row.acme_issuer, row.version.as_deref());
    registry
        .send_command(&row.id, update_site_command(payload))
        .await
}

/// Ids of the agents that currently serve `site_id`.
///
/// Must be resolved *before* the site row is deleted: afterwards a bound
/// agent's `site_id` is NULL (`ON DELETE SET NULL`) and the site is gone from
/// its owner's list, so nothing links the agent to the site any more.
pub async fn agents_serving_site(
    db: &impl sea_orm::ConnectionTrait,
    site_id: Uuid,
) -> Result<Vec<Uuid>, DbErr> {
    use sea_orm::{DbBackend, Statement};
    db.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT agent_id FROM site_delivery_nodes WHERE site_id=$1 ORDER BY agent_id", [site_id.into()]))
        .await?.into_iter().map(|row| row.try_get("", "agent_id")).collect()
}

/// Tells the agents that served a deleted site what they serve now.
///
/// `agent_ids` comes from [`agents_serving_site`], taken before the delete.
/// [`notify_config_changed`] cannot do this: it addresses agents by the site
/// they serve, and no agent serves a site that no longer exists — the edge
/// kept proxying it until something else happened to trigger a full push.
/// Visibility is re-read here, after the delete, so a formerly bound agent
/// receives whatever its unbound state now covers.
pub async fn notify_site_deleted(
    state: &AppState,
    site_id: Uuid,
    agent_ids: &[Uuid],
) {
    if agent_ids.is_empty() {
        tracing::debug!(%site_id, "no agent served the deleted site");
        return;
    }
    let delivered = push_current_bundles(state, site_id, agent_ids).await;
    tracing::info!(
        %site_id,
        total = agent_ids.len(),
        delivered,
        "site removal pushed to agents"
    );
}

/// Tells the agents a site used to run on what they serve now, after the
/// site's `target_tags` changed the set.
///
/// [`notify_config_changed`] cannot do this: it addresses the agents that
/// serve the site *after* the edit, so an agent that just lost the tag match
/// would keep proxying the site from its cache until an unrelated full push.
/// `agent_ids` comes from [`agents_serving_site`], taken before the update.
pub async fn notify_site_retargeted(
    state: &AppState,
    site_id: Uuid,
    agent_ids: &[Uuid],
) {
    if agent_ids.is_empty() {
        tracing::debug!(%site_id, "no agent served the retargeted site");
        return;
    }
    let delivered = push_current_bundles(state, site_id, agent_ids).await;
    tracing::info!(
        %site_id,
        total = agent_ids.len(),
        delivered,
        "site retarget pushed to agents"
    );
}

/// Re-reads each agent's visibility and pushes its full current bundle.
///
/// Shared by the delete and retarget paths: both move sites between agents and
/// need the *destination* state, not the changed site alone. Bundles are
/// cached per visible set, so agents serving the same sites share one build.
async fn push_current_bundles(
    state: &AppState,
    site_id: Uuid,
    agent_ids: &[Uuid],
) -> usize {
    let agents = match agent::Entity::find()
        .filter(agent::Column::Id.is_in(agent_ids.iter().copied()))
        .all(&state.db)
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(%site_id, error = %err, "failed to list agents for a bundle push");
            return 0;
        },
    };

    let mut bundle_cache: HashMap<(Vec<Uuid>, bool), SiteConfig> =
        HashMap::new();
    let mut delivered = 0usize;
    for row in &agents {
        let visible = match agent_visible_site_ids(&state.db, row).await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::warn!(
                    agent_id = %row.id,
                    %site_id,
                    error = %err,
                    "failed to resolve the sites of an agent"
                );
                continue;
            },
        };
        if push_visible_bundle(
            &state.db,
            &state.agents,
            row,
            &visible,
            &mut bundle_cache,
        )
        .await
        {
            delivered += 1;
        }
    }
    delivered
}

#[cfg(test)]
pub(crate) async fn check_legacy_ingress_delivery(
    db: &DatabaseConnection,
    owner_id: &str,
) {
    use crate::auth::password::hash_password_with_cost;
    use pingwaf_proto::control_plane::{
        control_plane_server::ControlPlane, GetSiteConfigRequest,
        RegisterAgentRequest, SyncRulesRequest,
    };
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    use tokio_stream::StreamExt;
    use tonic::{Code, Request};

    let sites = site::Entity::find().all(db).await.unwrap();
    let default = sites.iter().find(|s| s.ingress_port.is_none()).unwrap();
    let custom = sites
        .iter()
        .find(|s| s.ingress_port == Some(81) && s.domain == default.domain)
        .unwrap();
    let ids: Vec<_> = sites.iter().map(|s| s.id).collect();
    let assert_legacy = |config: &SiteConfig| {
        assert_eq!(config.sites.len(), 1);
        assert_eq!(config.sites[0].id, default.id.to_string());
        let rules = config.sites[0].rules.as_ref().unwrap();
        assert_eq!(rules.site_policies.len(), 1);
        assert_eq!(rules.site_policies[0].domain, default.domain);
    };
    assert_legacy(&build_site_config(db, Some(&ids), false).await.unwrap());
    let snapshot = crate::config_catalog::capture(
        db,
        VersionScope::Site(custom.id),
        false,
    )
    .await
    .unwrap();
    assert_eq!(snapshot["tables"]["sites"][0]["ingress_port"], 81);
    let history_before = crate::config_history::restorable_snapshot_hash(&snapshot).unwrap();
    for port in [84, 81] {
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE sites SET ingress_port = $1 WHERE id = $2",
            [port.into(), custom.id.into()],
        ))
        .await
        .unwrap();
        assert_eq!(
            crate::config_history::restorable_snapshot_hash(&crate::config_history::capture_site_snapshot(db, custom.id).await.unwrap()).unwrap()
                == history_before,
            port == 81
        );
    }

    let key_id = Uuid::new_v4();
    let raw_key = "pwk_legacy_delivery_test";
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "INSERT INTO api_keys (id, user_id, name, key_hash, key_prefix, created_at) \
         VALUES ($1, $2, 'legacy test', $3, 'pwk_lega', now())",
        [key_id.into(), Uuid::parse_str(owner_id).unwrap().into(), hash_password_with_cost(raw_key, 4).unwrap().into()],
    )).await.unwrap();
    let registry = AgentRegistry::new();
    let service = ControlPlaneService::new(
        db.clone(),
        std::sync::Arc::new(crate::config::ServerConfig::default()),
        registry.clone(),
        None,
        CacheStatusRegistry::new(),
    );
    let registered = service
        .register_agent(Request::new(RegisterAgentRequest {
            api_key: raw_key.into(),
            hostname: "legacy-delivery".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_legacy(registered.initial_config.as_ref().unwrap());
    let request_config = |site_id: String| {
        Request::new(GetSiteConfigRequest {
            agent_id: registered.agent_id.clone(),
            agent_token: registered.agent_token.clone(),
            site_id,
        })
    };
    let request_rules = |site_id: String| {
        Request::new(SyncRulesRequest {
            agent_id: registered.agent_id.clone(),
            agent_token: registered.agent_token.clone(),
            site_id,
            ..Default::default()
        })
    };
    for id in [String::new(), default.id.to_string()] {
        assert_legacy(
            &service
                .get_site_config(request_config(id.clone()))
                .await
                .unwrap()
                .into_inner(),
        );
        let mut stream = service
            .sync_rules(request_rules(id))
            .await
            .unwrap()
            .into_inner();
        let bundle = stream.next().await.unwrap().unwrap();
        assert_eq!(bundle.site_id, default.id.to_string());
        assert_eq!(bundle.site_policies.len(), 1);
        assert!(stream.next().await.is_none());
    }
    assert_eq!(
        service
            .get_site_config(request_config(custom.id.to_string()))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        service
            .sync_rules(request_rules(custom.id.to_string()))
            .await
            .err()
            .unwrap()
            .code(),
        Code::PermissionDenied
    );

    let agent_id = Uuid::parse_str(&registered.agent_id).unwrap();
    let (sender, mut rx) = tokio::sync::mpsc::channel(1);
    registry.connect_session(agent_id, sender, None).await;
    assert!(repush_agent_config(db, &registry, agent_id).await.unwrap());
    let Some(Payload::UpdateSite(update)) = rx.try_recv().unwrap().payload
    else {
        panic!("expected a legacy update");
    };
    assert_legacy(update.site_config.as_ref().unwrap());

    // The legacy single-binding branch must send an authoritative empty
    // replacement (discarding a previously served site), not silence.
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE agents SET site_id = $1 WHERE id = $2",
        [custom.id.into(), agent_id.into()],
    ))
    .await
    .unwrap();
    assert!(repush_agent_config(db, &registry, agent_id).await.unwrap());
    let Some(Payload::UpdateSite(update)) = rx.try_recv().unwrap().payload
    else {
        panic!("expected an authoritative empty legacy update");
    };
    assert!(update.site_config.unwrap().sites.is_empty());

    managed::check_postgres(db, &service, raw_key, key_id, default, custom)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The compact bundle must only go to agents that understand it: an old
    /// agent ignores the top-level map and would silently lose the group
    /// ranges (a security regression), so it keeps the legacy form.
    #[test]
    fn compact_ip_groups_require_the_new_agent() {
        assert!(agent_wants_compact_ip_groups(Some("0.33.20")));
        assert!(agent_wants_compact_ip_groups(Some("0.34.0")));
        assert!(!agent_wants_compact_ip_groups(Some("0.33.19")));
        assert!(!agent_wants_compact_ip_groups(Some("0.33.18")));
        assert!(!agent_wants_compact_ip_groups(None));
        assert!(!agent_wants_compact_ip_groups(Some("")));
    }

    /// A tag-targeted site follows the tag match and nothing else; a site
    /// without target tags keeps the legacy scope decision.
    #[test]
    fn site_visibility_prefers_tags_over_the_agent_scope() {
        let hk = vec!["region:hk".to_string()];
        let edge = vec!["region:hk".to_string(), "role:edge".to_string()];

        // No target tags: the agent scope decides, as before.
        assert!(site_is_visible(&[], &edge, true));
        assert!(!site_is_visible(&[], &edge, false));

        // Target tags: the intersection decides, whatever the scope says.
        assert!(site_is_visible(&hk, &edge, false));
        assert!(site_is_visible(&hk, &edge, true));
        assert!(!site_is_visible(&hk, &["region:sg".to_string()], true));
        assert!(!site_is_visible(&hk, &[], true));

        // Multiple target tags are an OR (the union of the clusters).
        let both = vec!["region:hk".to_string(), "region:sg".to_string()];
        assert!(site_is_visible(&both, &["region:sg".to_string()], false));
        assert!(!site_is_visible(&both, &["role:edge".to_string()], true));
    }
    use pingwaf_proto::control_plane::{RuleBundle, SslConfig};

    fn bundle(acme: bool) -> SiteConfig {
        SiteConfig {
            sites: vec![pingwaf_proto::control_plane::Site {
                id: "site-1".to_string(),
                rules: Some(RuleBundle {
                    ssl: Some(SslConfig {
                        cert_pem: "CERT".to_string(),
                        key_pem: "KEY".to_string(),
                        acme_enabled: acme,
                        acme_email: "ops@example.com".to_string(),
                        acme_challenge_type: 1,
                        acme_dns_provider: "cf".to_string(),
                        acme_dns_config: [(
                            "token".to_string(),
                            "secret".to_string(),
                        )]
                        .into_iter()
                        .collect(),
                        ..Default::default()
                    }.into()),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn consumer_bundle_keeps_pem_and_drops_acme_credentials() {
        let mut config = bundle(true);
        scope_acme_for_agent(&mut config, Uuid::new_v4(), false, None);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert_eq!(ssl.cert_pem, "CERT");
        assert_eq!(ssl.key_pem, "KEY");
        assert!(!ssl.acme_enabled);
        assert!(ssl.acme_email.is_empty());
        assert!(ssl.acme_dns_provider.is_empty());
        assert!(ssl.acme_dns_config.is_empty());
    }

    #[test]
    fn issuer_bundle_keeps_acme_credentials() {
        let mut config = bundle(true);
        scope_acme_for_agent(&mut config, Uuid::new_v4(), true, None);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert!(ssl.acme_enabled);
        assert_eq!(ssl.acme_dns_provider, "cf");
        assert_eq!(
            ssl.acme_dns_config.get("token"),
            Some(&"secret".to_string())
        );
    }

    /// Issue #132: a consumer agent gets the ACME material stripped from its
    /// bundle, so a site whose only source was a pending order carries nothing
    /// the data plane can present — `site_certificate_conf` returns `None`,
    /// the hostname never enters the SNI table, and every handshake for it
    /// fails (Cloudflare 525 / `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`).
    ///
    /// This pins the contract that makes that unreachable: the generated leaf
    /// stays in `cert_pem` as the fallback (see `site_cert::Replacement`), so
    /// stripping ACME never leaves the bundle empty.
    #[test]
    fn a_consumer_bundle_still_carries_the_fallback_pem() {
        let mut config = bundle(false);
        if let Some(ssl) = config.sites[0]
            .rules
            .as_mut()
            .and_then(|rules| rules.ssl.as_mut())
        {
            // The shape a pending ACME order has after the posture fix: the
            // generated leaf is what serves until issuance completes.
            ssl.cert_pem = "LEAF".to_string();
            ssl.key_pem = "LEAFKEY".to_string();
            ssl.acme_enabled = true;
            ssl.acme_email = "ops@example.com".to_string();
        }
        scope_acme_for_agent(&mut config, Uuid::new_v4(), false, None);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert!(!ssl.acme_enabled, "the order must not run on a consumer");
        assert_eq!(
            ssl.cert_pem, "LEAF",
            "the fallback leaf has to survive the ACME strip"
        );
        assert_eq!(ssl.key_pem, "LEAFKEY");
    }

    #[test]
    fn per_certificate_issuer_wins_over_the_agent_flag() {
        let designated = Uuid::new_v4();
        let other = Uuid::new_v4();

        // A flagged issuer that is not the designated one gets a consumer
        // bundle for this certificate.
        let mut config = bundle(true);
        config.sites[0]
            .rules
            .as_mut()
            .and_then(|rules| rules.ssl.as_mut())
            .expect("the test bundle carries TLS material")
            .acme_issuer_agent_id = designated.to_string();
        scope_acme_for_agent(&mut config, other, true, None);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert!(!ssl.acme_enabled);
        assert!(ssl.acme_dns_config.is_empty());

        // The designated agent keeps the material even without the agent-level
        // flag: the designation is the narrower permission.
        let mut config = bundle(true);
        config.sites[0]
            .rules
            .as_mut()
            .and_then(|rules| rules.ssl.as_mut())
            .expect("the test bundle carries TLS material")
            .acme_issuer_agent_id = designated.to_string();
        scope_acme_for_agent(&mut config, designated, false, None);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert!(ssl.acme_enabled);
        assert_eq!(ssl.acme_dns_provider, "cf");
    }
}
