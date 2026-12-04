//! Ordered snapshots. The transaction owns authorization, visibility, content
//! and ordering; no envelope may leave the process before it commits.

use chrono::Utc;
use pingwaf_proto::ManagedSnapshot;
use prost::Message;
use sea_orm::{
    AccessMode, ColumnTrait, ConnectionTrait, DatabaseConnection,
    DatabaseTransaction, DbBackend, DbErr, EntityTrait, IsolationLevel,
    QueryFilter, QueryOrder, Statement, TransactionTrait,
};
use sha2::{Digest, Sha256};
use tonic::Status;
use uuid::Uuid;

use crate::api::keys::key_allows_agent;
use crate::models::{
    agent, api_key, role, site, site_oidc, site_status, user,
};

use super::config::assemble_managed_config;
mod integrity;
pub(super) use integrity::{observe_page, page_rules, read_pages};

pub(super) async fn build_snapshot(
    db: &DatabaseConnection,
    agent_id: Uuid,
    session_id: Uuid,
    supports_site_handlers: bool,
    supports_site_archives: bool,
    supports_page_integrity: bool,
    supports_dynamic_pages: bool,
    supports_panel_listeners: bool,
    supports_large_site_archives: bool,
    supports_compact_ip_groups: bool,
) -> Result<ManagedSnapshot, Status> {
    const MAX_ATTEMPTS: usize = 3;
    for _ in 0..MAX_ATTEMPTS {
        match build_once(db, agent_id, session_id, supports_site_handlers, supports_site_archives, supports_page_integrity, supports_dynamic_pages, supports_panel_listeners, supports_large_site_archives, supports_compact_ip_groups).await {
            Ok(snapshot) => return Ok(snapshot),
            Err(BuildError::Forbidden) => {
                return Err(Status::permission_denied(
                    "agent is not authorized",
                ));
            },
            Err(BuildError::Storage(err)) if is_serialization_failure(&err) => {
            },
            Err(BuildError::TooLarge) => {
                return Err(Status::resource_exhausted(
                    "configuration exceeds snapshot limit",
                ));
            },
            Err(BuildError::ListenerPolicy(reason)) => return Err(Status::failed_precondition(reason)),
            Err(BuildError::Storage(err)) => {
                tracing::warn!(%agent_id, error = %err, "managed snapshot unavailable");
                return Err(Status::internal("configuration unavailable"));
            },
        }
    }
    Err(Status::aborted("configuration changed; retry snapshot"))
}

/// Refresh the report scope even on an already-open stream. Registration or
/// site changes may have been committed by a different control-plane replica.
pub(super) async fn heartbeat_scope(
    db: &DatabaseConnection,
    agent_id: Uuid,
    session_id: Uuid,
) -> Result<Vec<Uuid>, Status> {
    async fn read_scope(
        db: &DatabaseConnection,
        agent_id: Uuid,
        session_id: Uuid,
    ) -> Result<Vec<Uuid>, BuildError> {
        let tx = db
            .begin_with_config(
                Some(IsolationLevel::RepeatableRead),
                Some(AccessMode::ReadOnly),
            )
            .await?;
        require_session(&tx, agent_id, session_id).await?;
        let (agent, owner_id) = authorize(&tx, agent_id).await?;
        let sites = visible_sites(&tx, &agent, owner_id).await?;
        tx.commit().await?;
        Ok(sites.into_iter().map(|site| site.id).collect())
    }
    status_for_scope(agent_id, read_scope(db, agent_id, session_id).await)
}

pub(super) async fn authorize_session(
    db: &DatabaseConnection,
    agent_id: Uuid,
    session_id: Uuid,
) -> Result<agent::Model, Status> {
    async fn read_identity(
        db: &DatabaseConnection,
        agent_id: Uuid,
        session_id: Uuid,
    ) -> Result<agent::Model, BuildError> {
        let tx = db
            .begin_with_config(
                Some(IsolationLevel::RepeatableRead),
                Some(AccessMode::ReadOnly),
            )
            .await?;
        require_session(&tx, agent_id, session_id).await?;
        let (row, _) = authorize(&tx, agent_id).await?;
        tx.commit().await?;
        Ok(row)
    }
    status_for_scope(agent_id, read_identity(db, agent_id, session_id).await)
}

pub(super) async fn visitor_site(
    db: &DatabaseConnection,
    agent_id: Uuid,
    session_id: Uuid,
    site_id: Uuid,
) -> Result<site::Model, Status> {
    async fn read_site(
        db: &DatabaseConnection,
        agent_id: Uuid,
        session_id: Uuid,
        site_id: Uuid,
    ) -> Result<site::Model, BuildError> {
        let tx = db
            .begin_with_config(
                Some(IsolationLevel::RepeatableRead),
                Some(AccessMode::ReadOnly),
            )
            .await?;
        require_session(&tx, agent_id, session_id).await?;
        let (agent, owner) = authorize(&tx, agent_id).await?;
        let site = super::agent_site_query(&agent)
            .filter(site::Column::Id.eq(site_id))
            .filter(site::Column::UserId.eq(owner))
            .filter(site::Column::Status.eq(site_status::ACTIVE))
            .filter(site::Column::IngressPort.is_not_null())
            .filter(site::Column::IngressProtocol.eq("https"))
            .one(&tx)
            .await?
            .ok_or(BuildError::Forbidden)?;
        let permits_visitor =
            site_oidc::Entity::find()
                .filter(site_oidc::Column::SiteId.eq(site_id))
                .filter(site_oidc::Column::Enabled.eq(true))
                .filter(site_oidc::Column::AuthMode.is_in([
                    site_oidc::AuthMode::LOCAL,
                    site_oidc::AuthMode::BOTH,
                ]))
                .one(&tx)
                .await?
                .is_some();
        if !permits_visitor {
            return Err(BuildError::Forbidden);
        }
        tx.commit().await?;
        Ok(site)
    }
    status_for_scope(
        agent_id,
        read_site(db, agent_id, session_id, site_id).await,
    )
}

pub(super) async fn content_chunk(
    db: &DatabaseConnection, agent_id: Uuid, session: Uuid, site: Uuid, digest: String, offset: u32,
    supports_large: bool,
) -> Result<pingwaf_proto::SiteContentChunk, Status> {
    let read = async {
        let tx = db.begin_with_config(Some(IsolationLevel::RepeatableRead), Some(AccessMode::ReadOnly)).await?;
        require_session(&tx, agent_id, session).await?;
        let (_, owner) = authorize(&tx, agent_id).await?;
        let row = tx.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT substring(r.archive FROM $5 FOR 262144) AS data, octet_length(r.archive) AS size
             FROM static_releases r JOIN sites s ON s.id=r.site_id JOIN panel_site_listeners a ON a.site_id=s.id
             WHERE a.agent_id=$1 AND s.user_id=$2 AND s.id=$3 AND r.digest=$4 AND s.status='active'
               AND s.site_handler->>'kind'='zip' AND s.site_handler->>'digest'=r.digest AND $5<=octet_length(r.archive)
               AND ($6 OR octet_length(r.archive)<=$7)",
            [agent_id.into(), owner.into(), site.into(), digest.into(), ((offset + 1) as i32).into(),
                supports_large.into(), (pingwaf_content::MAX_UPLOAD as i32).into()]
        )).await?.ok_or(BuildError::Forbidden)?;
        let chunk = pingwaf_proto::SiteContentChunk {
            total_size: row.try_get::<i32>("", "size")? as u32,
            data: row.try_get("", "data")?,
        };
        tx.commit().await?;
        Ok(chunk)
    }.await;
    status_for_scope(agent_id, read)
}

fn status_for_scope<T>(
    agent_id: Uuid,
    result: Result<T, BuildError>,
) -> Result<T, Status> {
    match result {
        Ok(value) => Ok(value),
        Err(BuildError::Forbidden) => {
            Err(Status::permission_denied("agent is not authorized"))
        },
        Err(err) => {
            tracing::warn!(%agent_id, error = ?err, "managed authorization unavailable");
            Err(Status::internal("authorization unavailable"))
        },
    }
}

#[derive(Debug)]
enum BuildError {
    ListenerPolicy(String),
    Forbidden,
    TooLarge,
    Storage(DbErr),
}

impl From<DbErr> for BuildError {
    fn from(err: DbErr) -> Self {
        Self::Storage(err)
    }
}

fn is_serialization_failure(err: &DbErr) -> bool {
    crate::api::error::database_error(err)
        .is_some_and(|db| db.code().as_deref() == Some("40001"))
}

async fn build_once(
    db: &DatabaseConnection,
    agent_id: Uuid,
    session_id: Uuid,
    supports_site_handlers: bool,
    supports_site_archives: bool,
    supports_page_integrity: bool,
    supports_dynamic_pages: bool,
    supports_panel_listeners: bool,
    supports_large_site_archives: bool,
    supports_compact_ip_groups: bool,
) -> Result<ManagedSnapshot, BuildError> {
    let tx = db
        .begin_with_config(Some(IsolationLevel::RepeatableRead), None)
        .await?;
    let snapshot = build_in_view(&tx, agent_id, session_id, supports_site_handlers, supports_site_archives, supports_page_integrity, supports_dynamic_pages, supports_panel_listeners, supports_large_site_archives, supports_compact_ip_groups).await?;
    tx.commit().await?;
    Ok(snapshot)
}

async fn build_in_view(
    tx: &DatabaseTransaction,
    agent_id: Uuid,
    session_id: Uuid,
    supports_site_handlers: bool,
    supports_site_archives: bool,
    supports_page_integrity: bool,
    supports_dynamic_pages: bool,
    supports_panel_listeners: bool,
    supports_large_site_archives: bool,
    supports_compact_ip_groups: bool,
) -> Result<ManagedSnapshot, BuildError> {
    require_session(tx, agent_id, session_id).await?;
    let (agent, owner_id) = authorize(tx, agent_id).await?;
    let mut sites = visible_sites(tx, &agent, owner_id).await?;
    if !supports_panel_listeners {
        sites.retain(|site| site.ingress_port.is_none() || (agent.site_scope == "selected" && site.target_tags.is_empty()));
    }
    if !supports_site_archives { sites.retain(|site| site.site_handler.as_ref().and_then(|v| v["kind"].as_str()) != Some("zip")); }
    if !supports_site_handlers { sites.retain(|site| site.site_handler.is_none()); }
    if !supports_large_site_archives {
        let large = large_archives(tx, &sites).await?;
        sites.retain(|site| !large.contains(&site.id));
    }
    let mut config = super::config::assemble_managed_config_for(tx, &sites, supports_compact_ip_groups).await?;
    super::scope_acme_sites(config.sites.iter_mut().filter_map(|entry| entry.site.as_mut()), agent_id, agent.acme_issuer, agent.version.as_deref());
    if !supports_dynamic_pages { config.sites.retain(|s| s.protected_pages.iter().all(|r| r.dynamic_stage == "off" || r.dynamic_stage.is_empty())); }
    if !supports_page_integrity { config.sites.retain(|site| site.protected_pages.is_empty()); }
    if !config.ip_groups.is_empty() {
        let keys: std::collections::HashSet<_> = config.sites.iter()
            .filter_map(|s| s.site.as_ref()?.rules.as_ref())
            .flat_map(|b| b.ip_group_keys.iter()).collect();
        config.ip_groups.retain(|g| keys.contains(&g.group_key));
    }
    if supports_panel_listeners {
        let mut listeners = pingwaf_proto::PanelListeners::for_sites(&config.sites);
        let mut policy = crate::listener_policy::read(tx, agent_id).await?;
        listeners.policy_revision = policy.revision;
        if !listeners.endpoints.is_empty() {
            policy.normalize().map_err(BuildError::ListenerPolicy)?;
            policy.apply(&mut listeners).map_err(BuildError::ListenerPolicy)?;
        }
        listeners.unmatched_pages = super::config::unmatched_host_pages(tx).await?;
        config.listeners = Some(listeners);
    }
    let limit = if supports_compact_ip_groups {
        pingwaf_proto::MAX_COMPACT_MANAGED_CONFIG_BYTES
    } else {
        pingwaf_proto::MAX_MANAGED_CONFIG_BYTES
    };
    if config.encoded_len() > limit {
        return Err(BuildError::TooLarge);
    }
    let authority_epoch = authority_epoch(tx).await?;
    let generation = allocate_generation(tx, agent_id, session_id).await?;
    let encoded = config.encode_to_vec();
    let hash = hex::encode(Sha256::digest(&encoded));
    crate::api::static_operations::snapshot_issued(tx,agent_id,session_id,authority_epoch,generation,&hash,&config).await?;
    Ok(ManagedSnapshot {
        authority_epoch: authority_epoch.to_string(),
        generation,
        config_hash: hash,
        config: encoded,
        session_id: session_id.to_string(),
        lease_seconds: 0, // Only the authenticated RPC grants forwarding.
    })
}

async fn require_session(
    tx: &DatabaseTransaction,
    agent_id: Uuid,
    session_id: Uuid,
) -> Result<(), BuildError> {
    if current_session(tx, agent_id).await? != Some(session_id) {
        return Err(BuildError::Forbidden);
    }
    Ok(())
}

async fn authorize(
    tx: &impl ConnectionTrait,
    agent_id: Uuid,
) -> Result<(agent::Model, Uuid), BuildError> {
    let row = agent::Entity::find_by_id(agent_id)
        .one(tx)
        .await?
        .ok_or(BuildError::Forbidden)?;
    let key = api_key::Entity::find_by_id(
        row.api_key_id.ok_or(BuildError::Forbidden)?,
    )
    .one(tx)
    .await?
    .ok_or(BuildError::Forbidden)?;
    if !key_allows_agent(&key)
        || key.expires_at.is_some_and(|when| when <= Utc::now())
    {
        return Err(BuildError::Forbidden);
    }
    let owner = user::Entity::find_by_id(key.user_id)
        .one(tx)
        .await?
        .ok_or(BuildError::Forbidden)?;
    if owner.disabled || !role::is_valid(&owner.role) {
        return Err(BuildError::Forbidden);
    }
    Ok((row, owner.id))
}

fn unavailable(reason: &str) -> crate::api::error::ApiError {
    crate::api::error::ApiError::BadRequest(reason.into())
        .with_code("site.ingress_unavailable")
}

/// Check both the durable identity and the inventory of that exact authenticated stream.
pub(crate) async fn check_agent_ingress(
    tx: &impl ConnectionTrait,
    agents: &super::AgentRegistry,
    agent_id: Uuid,
    owner: Uuid,
    port: i32,
    protocol: &str,
) -> Result<(), crate::api::error::ApiError> {
    let (agent, key_owner) =
        authorize(tx, agent_id).await.map_err(|err| match err {
            BuildError::Storage(db) => crate::api::error::ApiError::from(db),
            _ => unavailable("agent authorization is unavailable"),
        })?;
    if key_owner != owner || !matches!(agent.site_scope.as_str(), "selected" | "all") {
        return Err(unavailable(
            "node must have a valid site scope and the same owner",
        ));
    }
    let session = current_session(tx, agent_id)
        .await?
        .ok_or_else(|| unavailable(&format!("node {agent_id} has no current managed session")))?;
    let inventory = agents.session_ingress(agent_id, session).await
        .ok_or_else(|| unavailable(&format!("node {agent_id} listener inventory is unavailable")))?;
    if inventory.panel.is_none() || !inventory.dynamic_bind {
        return Err(unavailable("upgrade this node to support panel-managed listeners"));
    }
    if inventory.panel.as_ref().is_some_and(|p| p.infrastructure_ports.contains(&(port as u32))) {
        return Err(unavailable(&format!("node {agent_id} reserves port {port} for infrastructure")));
    }
    let slots = available_listener_slots(tx, agent_id, &inventory).await?;
    let usable = match inventory.listeners.iter().find(|entry| entry.port as i32 == port) {
        Some(entry) => entry.state() == pingwaf_proto::IngressBindState::Bound
            && matches!((entry.protocol(), protocol),
                (pingwaf_proto::IngressProtocol::Http, "http") |
                (pingwaf_proto::IngressProtocol::Https, "https")),
        None => slots > 0,
    };
    if !usable || agents.reserved_ports.contains(&(port as u16)) {
        return Err(unavailable(
            "agent has no recent bound listener for the requested port and protocol",
        ));
    }
    Ok(())
}

#[derive(serde::Serialize)]
pub(crate) struct IngressAgentOption {
    automatic: bool,
    supports_site_handlers: bool,
    supports_site_archives: bool,
    supports_large_site_archives: bool,
    supports_directory_import: bool,
    static_directories: std::collections::HashMap<String, String>,
    id: Uuid,
    name: String,
    dynamic_bind: bool,
    available_slots: usize,
    unavailable_ports: Vec<u32>,
    listeners: Vec<(i32, &'static str)>,
}

/// Validate all endpoints against the same site's assignment. Older agents
/// decode only the primary listener, even when their inventory contains all ports.
pub(crate) async fn check_agent_site(
    tx: &impl ConnectionTrait,
    agents: &super::AgentRegistry,
    id: Uuid,
    site: &site::Model,
) -> Result<(), crate::api::error::ApiError> {
    let (Some(port), Some(protocol)) = (site.ingress_port, site.ingress_protocol.as_deref()) else { return Ok(()); };
    check_agent_ingress(tx, agents, id, site.user_id, port, protocol).await?;
    if let Some(value) = &site.site_handler {
        let session = current_session(tx, id).await?.ok_or_else(|| unavailable("node session has ended"))?;
        let report = agents.session_ingress(id, session).await.unwrap_or_default();
        if !report.supports_site_handlers || (value["kind"] == "zip" && !report.supports_site_archives) {
            return Err(unavailable(&format!("node {id} does not support this site handler")));
        }
        if !report.supports_large_site_archives && large_archives(tx, std::slice::from_ref(site)).await?.contains(&site.id) {
            return Err(unavailable(&format!("node {id} does not support large managed archives")));
        }
        if let Some(dir) = value.get("directory_id").and_then(|v| v.as_str()) {
            let digest = value["digest"].as_str().unwrap_or("");
            let cached = value["rollback"] == true && report.prepared_directories.contains(&format!("{}/{digest}", site.id));
            if !cached && report.static_directories.get(dir).map(String::as_str) != Some(digest) {
                return Err(unavailable(&format!("registered directory {dir} is unavailable or differs on node {id}")));
            }
        }
    }
    if !site.additional_ingresses.is_empty() {
        let session = current_session(tx, id).await?.ok_or_else(|| unavailable("node session has ended"))?;
        if !agents.session_ingress(id, session).await.is_some_and(|report| report.dynamic_bind) {
            return Err(unavailable("node does not support multiple site listeners"));
        }
        for entry in &site.additional_ingresses {
            let (port, protocol) = site::parse_listener(entry).ok_or_else(|| unavailable("invalid site listener"))?;
            check_agent_ingress(tx, agents, id, site.user_id, i32::from(port), protocol).await?;
        }
    }
    Ok(())
}

async fn available_listener_slots(db: &impl ConnectionTrait, id: Uuid, inventory: &pingwaf_proto::IngressListeners) -> Result<usize, DbErr> {
    let Some(panel) = inventory.panel.as_ref().filter(|_| inventory.dynamic_bind) else { return Ok(0) };
    let policy = crate::listener_policy::read(db, id).await?;
    let addresses = policy.addresses.as_ref().map_or(0, Vec::len);
    Ok(pingwaf_proto::MAX_INGRESS_LISTENERS.saturating_sub(panel.sockets.len()).checked_div(addresses).unwrap_or(0))
}

pub(crate) async fn ingress_agent_options(
    db: &impl ConnectionTrait,
    registry: &super::AgentRegistry,
    owner: Uuid,
    site_id: Option<Uuid>,
) -> Result<Vec<IngressAgentOption>, DbErr> {
    let target_tags = match site_id {
        Some(id) => site::Entity::find_by_id(id).filter(site::Column::UserId.eq(owner))
            .one(db).await?.map(|s| s.target_tags).unwrap_or_default(),
        None => Vec::new(),
    };
    let mut options = Vec::new();
    for id in registry.managed_stream_ids().await {
        let Some(session) = current_session(db, id).await? else {
            continue;
        };
        let Some(inventory) = registry.session_ingress(id, session).await else { continue };
        if inventory.panel.is_none() || !inventory.dynamic_bind { continue; }
        let available_slots = available_listener_slots(db, id, &inventory).await?;
        let mut listeners = Vec::new();
        let mut unavailable_ports = inventory.panel.as_ref().map(|p| p.infrastructure_ports.clone()).unwrap_or_default();
        for entry in &inventory.listeners {
            if entry.state() != pingwaf_proto::IngressBindState::Bound || registry.reserved_ports.contains(&(entry.port as u16)) {
                unavailable_ports.push(entry.port);
            } else {
                let scheme = match entry.protocol() {
                    pingwaf_proto::IngressProtocol::Http => "http",
                    pingwaf_proto::IngressProtocol::Https => "https",
                    _ => continue,
                };
                listeners.push((entry.port as i32, scheme));
            }
        }
        let dynamic_bind = inventory.panel.is_some() && inventory.dynamic_bind;
        unavailable_ports.sort_unstable();
        unavailable_ports.dedup();
        if listeners.is_empty() && !dynamic_bind {
            continue;
        }
        match authorize(db, id).await {
            Ok((agent, key_owner))
                if key_owner == owner && (agent.site_id.is_none() || agent.site_id == site_id)
                    && matches!(agent.site_scope.as_str(), "selected" | "all")
                    && super::site_is_visible(&target_tags, &agent.tags, true) =>
            {
                options.push(IngressAgentOption {
                    automatic: agent.site_scope == "all" || !target_tags.is_empty(),
                    supports_site_handlers: inventory.supports_site_handlers,
                    supports_site_archives: inventory.supports_site_archives,
                    supports_large_site_archives: inventory.supports_large_site_archives,
                    supports_directory_import: inventory.supports_directory_import,
                    static_directories: inventory.static_directories,
                    id,
                    name: agent.display_name.unwrap_or(agent.hostname),
                    dynamic_bind,
                    available_slots,
                    unavailable_ports,
                    listeners,
                });
            },
            Err(BuildError::Storage(err)) => return Err(err),
            _ => {},
        }
    }
    options.sort_by(|a, b| (&a.name, a.id).cmp(&(&b.name, b.id)));
    Ok(options)
}

#[derive(serde::Serialize)]
pub(crate) struct SiteDeployment {
    pub summary: EntrySummary,
    desired_revision: Option<String>,
    nodes: Vec<DeploymentNode>,
}

#[derive(Default, serde::Serialize)]
pub(crate) struct EntrySummary {
    nodes_total: usize,
    nodes_applied: usize,
    nodes_withdrawn: usize,
    applied: usize,
    total: usize,
    unknown: usize,
    failed: usize,
}

#[derive(serde::Serialize)]
struct EntryObservation {
    port: i32,
    protocol: String,
    state: &'static str,
    failure_code: Option<String>,
    observed_at: Option<chrono::DateTime<Utc>>,
    applied_revision: Option<String>,
    bound: Option<bool>,
}

#[derive(serde::Serialize)]
struct DeploymentNode {
    connected: bool,
    manual_sync: Option<DeploymentSync>,
    scope: String,
    entries: Vec<EntryObservation>,
    failure_code: Option<String>,
    id: Uuid,
    name: String,
    bound: Option<bool>,
    observed_at: Option<chrono::DateTime<Utc>>,
    applied_revision: Option<String>,
    state: &'static str,
}

#[derive(serde::Serialize)]
struct DeploymentSync {
    status: &'static str,
    requested_at: chrono::DateTime<Utc>,
}

pub(crate) async fn site_deployment(
    tx: &DatabaseTransaction,
    registry: &super::AgentRegistry,
    model: &site::Model,
) -> Result<SiteDeployment, DbErr> {
    let mut revisions = desired_revisions(tx, std::slice::from_ref(model)).await?;
    let large = large_archives(tx, std::slice::from_ref(model)).await?;
    deployment_with_revision(tx, registry, model, authority_epoch(tx).await?, revisions.remove(&model.id), large.contains(&model.id)).await
}

async fn large_archives(
    tx: &impl ConnectionTrait,
    rows: &[site::Model],
) -> Result<std::collections::HashSet<Uuid>, DbErr> {
    let (ids, digests): (Vec<_>, Vec<_>) = rows
        .iter()
        .filter_map(|site| {
            let handler = site.site_handler.as_ref()?;
            (handler["kind"] == "zip")
                .then_some((site.id, handler["digest"].as_str()?.to_owned()))
        })
        .unzip();
    if ids.is_empty() {
        return Ok(Default::default());
    }
    tx.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT r.site_id FROM static_releases r JOIN unnest($1::uuid[],$2::text[]) AS v(site_id,digest)
         USING(site_id,digest) WHERE octet_length(r.archive)>$3",
        [ids.into(), digests.into(), (pingwaf_content::MAX_UPLOAD as i32).into()])).await?
        .into_iter().map(|row| row.try_get("", "site_id")).collect()
}

pub(crate) async fn static_site_revision(
    tx: &DatabaseTransaction,
    row: &site::Model,
) -> Result<Option<String>, DbErr> {
    Ok(desired_revisions(tx, std::slice::from_ref(row))
        .await?
        .remove(&row.id))
}

async fn desired_revisions(tx: &DatabaseTransaction, rows: &[site::Model]) -> Result<std::collections::HashMap<Uuid,String>, DbErr> {
    let active: Vec<_> = rows.iter().filter(|r| r.status == site_status::ACTIVE).cloned().collect();
    Ok(assemble_managed_config(tx, &active).await?.sites.into_iter().filter_map(|s|
        Some((Uuid::parse_str(&s.site?.id).ok()?, s.site_revision))).collect())
}

pub(crate) async fn deployment_summaries(tx: &DatabaseTransaction, registry: &super::AgentRegistry, rows: &[site::Model])
    -> Result<std::collections::HashMap<Uuid, EntrySummary>, DbErr> {
    let epoch = authority_epoch(tx).await?;
    let mut revisions = desired_revisions(tx, rows).await?;
    let large = large_archives(tx, rows).await?;
    let mut result = std::collections::HashMap::new();
    for row in rows {
        result.insert(row.id, deployment_with_revision(tx, registry, row, epoch, revisions.remove(&row.id), large.contains(&row.id)).await?.summary);
    }
    Ok(result)
}

async fn observe_entries(registry: &super::AgentRegistry, model: &site::Model, id: Uuid,
    session: Option<Uuid>, epoch: Uuid, desired_revision: Option<&str>, large: bool) -> Vec<EntryObservation> {
    let ports = match model.ingress_port.zip(model.ingress_protocol.as_deref()) {
        Some(primary) => std::iter::once(primary).chain(model.additional_ingresses.iter()
            .filter_map(|entry| site::parse_listener(entry)).map(|(port, protocol)| (i32::from(port), protocol))).collect(),
        None => vec![(80, "http"), (443, "https")],
    };
    let mut entries = Vec::with_capacity(ports.len());
    let capability_issue = if large && desired_revision.is_some() {
        let report = match session {
            Some(session) => registry.session_ingress(id, session).await,
            None => None,
        };
        match report {
            Some(r) if r.supports_large_site_archives => None,
            Some(_) => Some(("failed", "large_archive_unsupported")),
            None => Some(("unknown", "large_archive_capability_unknown")),
        }
    } else { None };
    for (port, protocol) in ports {
        let (bound, report) = match session {
            Some(session) => registry.site_observation(id, session, port, protocol, model.id, epoch).await,
            None => (None, None),
        };
        let (observed_at, applied_revision, received_revision, failure) = report
            .map(|(at, rev, receipt, failure)| (Some(at), rev, receipt, failure)).unwrap_or_default();
        let bound = if failure.as_deref() == Some("bind_failed") && bound.is_some() { Some(false) } else { bound };
        let state = match (desired_revision, applied_revision.as_deref(), bound, observed_at) {
            (None, Some(_), _, _) => "revoking",
            (None, None, _, Some(_)) => "withdrawn",
            (Some(want), Some(have), Some(true), _) if want == have => "applied",
            (_, _, None, _) | (_, _, _, None) => "unknown",
            (Some(want), _, _, _) if received_revision.as_deref() == Some(want) => match failure.as_deref() {
                Some("pending") => "pending", Some(_) => "failed", None => "received",
            },
            _ => "pending",
        };
        let (state, failure_code) = if let Some((state, reason)) = capability_issue {
            (state, Some(reason.to_owned()))
        } else { (state, failure.filter(|_| state == "failed")) };
        entries.push(EntryObservation { port, protocol: protocol.into(), state, bound, applied_revision, observed_at, failure_code });
    }
    entries
}

#[derive(serde::Serialize)]
pub(crate) struct NodeSiteEntries {
    handler_kind: Option<String>,
    id: Uuid,
    domain: String,
    status: String,
    entries: Vec<EntryObservation>,
}

async fn node_scope(tx: &DatabaseTransaction, id: Uuid, caller_owner: Option<Uuid>)
    -> Result<Option<(sea_orm::Select<site::Entity>, Option<Uuid>)>, DbErr> {
    let row = match authorize(tx, id).await {
        Ok((row, owner)) if caller_owner.is_none_or(|user| user == owner) => row,
        Err(BuildError::Storage(err)) => return Err(err),
        _ => return Ok(None),
    };
    let session = current_session(tx, id).await?;
    let mut sites = super::agent_site_query(&row);
    if row.site_scope == "all" && session.is_none() {
        // Legacy all-scope nodes receive only default listeners, as in panel_site_listeners.
        sites = sites.filter(site::Column::IngressPort.is_null());
    }
    Ok(Some((sites, session)))
}

#[derive(Debug, Default, serde::Serialize)]
pub(crate) struct NodeSummary {
    sites: usize,
    total: usize,
    applied: usize,
    failures: Vec<NodeFailure>,
}

#[derive(Debug, serde::Serialize)]
struct NodeFailure {
    site_id: Uuid,
    domain: String,
    port: i32,
    protocol: String,
    reason: Option<String>,
}

pub(crate) async fn node_summaries(tx: &DatabaseTransaction, registry: &super::AgentRegistry,
    ids: &[Uuid], owner: Option<Uuid>) -> Result<std::collections::HashMap<Uuid, NodeSummary>, DbErr> {
    use sea_orm::QuerySelect;
    use std::collections::{HashMap, HashSet};
    let mut assigned = Vec::new();
    let mut distinct = HashSet::new();
    for &id in ids {
        if let Some((sites, session)) = node_scope(tx, id, owner).await? {
            let keys: Vec<Uuid> = sites.select_only().column(site::Column::Id)
                .order_by_asc(site::Column::Domain).order_by_asc(site::Column::Id)
                .into_tuple().all(tx).await?;
            distinct.extend(keys.iter().copied());
            assigned.push((id, session, keys));
        }
    }
    let models = site::Entity::find().filter(site::Column::Id.is_in(distinct)).all(tx).await?;
    let revisions = desired_revisions(tx, &models).await?;
    let large = large_archives(tx, &models).await?;
    let models: HashMap<_, _> = models.into_iter().map(|m| (m.id, m)).collect();
    let epoch = authority_epoch(tx).await?;
    let mut result = HashMap::new();
    for (id, session, keys) in assigned {
        let mut summary = NodeSummary { sites: keys.len(), ..Default::default() };
        for key in keys {
            let model = &models[&key];
            for entry in observe_entries(registry, model, id, session, epoch, revisions.get(&key).map(String::as_str), large.contains(&key)).await {
                summary.total += 1;
                if entry.state == "applied" { summary.applied += 1; }
                if entry.state == "failed" {
                    summary.failures.push(NodeFailure { site_id: key, domain: model.domain.clone(),
                        port: entry.port, protocol: entry.protocol, reason: entry.failure_code });
                }
            }
        }
        result.insert(id, summary);
    }
    Ok(result)
}

pub(crate) async fn node_site_entries(
    tx: &DatabaseTransaction, registry: &super::AgentRegistry, id: Uuid, caller_owner: Option<Uuid>,
    mut page: crate::api::common::Pagination,
) -> Result<crate::api::common::Page<NodeSiteEntries>, DbErr> {
    use crate::api::common::Page;
    use sea_orm::PaginatorTrait;
    let Some((sites, session)) = node_scope(tx, id, caller_owner).await? else {
        return Ok(Page::new(Vec::new(), 0, page));
    };
    let pages = sites.order_by_asc(site::Column::Domain).order_by_asc(site::Column::Id).paginate(tx, page.limit());
    let total = pages.num_items().await?;
    page.page = page.page.min(total.div_ceil(page.limit()).max(1));
    let models = pages.fetch_page(page.index()).await?;
    let mut items = Vec::with_capacity(models.len());
    if !models.is_empty() {
        let revisions = desired_revisions(tx, &models).await?;
        let large = large_archives(tx, &models).await?;
        let epoch = authority_epoch(tx).await?;
        for model in models {
            let entries = observe_entries(registry, &model, id, session, epoch, revisions.get(&model.id).map(String::as_str), large.contains(&model.id)).await;
            let handler_kind = model.site_handler.as_ref().and_then(|v|v["kind"].as_str()).map(str::to_owned);
            items.push(NodeSiteEntries { handler_kind, id: model.id, domain: model.domain, status: model.status, entries });
        }
    }
    Ok(Page::new(items, total, page))
}

async fn deployment_with_revision(tx: &DatabaseTransaction, registry: &super::AgentRegistry, model: &site::Model,
    epoch: Uuid, desired_revision: Option<String>, large: bool) -> Result<SiteDeployment, DbErr> {
    let mut result = SiteDeployment { desired_revision, nodes: Vec::new(), summary: EntrySummary::default() };
    for id in effective_agents(tx, model).await? {
        let agent = match authorize(tx, id).await {
            Ok((agent, owner))
                if owner == model.user_id =>
            {
                agent
            },
            Err(BuildError::Storage(db)) => return Err(db),
            _ => continue,
        };
        let session = current_session(tx, id).await?;
        let entries = observe_entries(registry, model, id, session, epoch, result.desired_revision.as_deref(), large).await;
        for entry in &entries {
            result.summary.total += 1;
            result.summary.applied += usize::from(entry.state == "applied");
            result.summary.unknown += usize::from(entry.state == "unknown");
            result.summary.failed += usize::from(entry.state == "failed");
        }
        let primary = &entries[0];
        let state = if entries.iter().all(|e| e.state == primary.state) { primary.state }
            else if entries.iter().any(|e| e.state == "failed") { "failed" } else { "pending" };
        let (connected, receipt) = registry.deployment_connection(id).await;
        result.summary.nodes_total += 1;
        result.summary.nodes_applied += usize::from(connected && state == "applied");
        result.summary.nodes_withdrawn += usize::from(connected && state == "withdrawn");
        let manual_sync = receipt.map(|(status, requested_at)| DeploymentSync { status, requested_at });
        result.nodes.push(DeploymentNode { connected, manual_sync, id, name: agent.display_name.unwrap_or(agent.hostname), scope: agent.site_scope,
            failure_code: entries.iter().find_map(|e| e.failure_code.clone()), observed_at: primary.observed_at,
            applied_revision: primary.applied_revision.clone().filter(|_| state == "applied"), bound: primary.bound, state, entries });
    }
    Ok(result)
}

async fn effective_agents(
    tx: &impl ConnectionTrait,
    site: &site::Model,
) -> Result<Vec<Uuid>, DbErr> {
    let query = if matches!(
        site.site_handler.as_ref().and_then(|h| h["kind"].as_str()),
        Some("zip" | "static")
    ) {
        "SELECT agent_id FROM static_site_target_nodes WHERE site_id=$1 ORDER BY agent_id"
    } else {
        "SELECT DISTINCT agent_id FROM panel_site_listeners WHERE site_id=$1 ORDER BY agent_id"
    };
    tx.query_all_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        query,
        [site.id.into()],
    ))
    .await?
    .into_iter()
    .map(|row| row.try_get("", "agent_id"))
    .collect()
}

pub(crate) async fn check_large_site_targets(
    tx: &impl ConnectionTrait,
    registry: &super::AgentRegistry,
    site: &site::Model,
) -> Result<(), crate::api::error::ApiError> {
    if large_archives(tx, std::slice::from_ref(site))
        .await?
        .contains(&site.id)
    {
        for id in effective_agents(tx, site).await? {
            require_large_capability(tx, registry, id).await?;
        }
    }
    Ok(())
}

async fn require_large_capability(
    tx: &impl ConnectionTrait,
    registry: &super::AgentRegistry,
    id: Uuid,
) -> Result<(), crate::api::error::ApiError> {
    if let Some(session) = current_session(tx, id).await? {
        if registry
            .session_ingress(id, session)
            .await
            .is_some_and(|r| r.supports_large_site_archives)
        {
            return Ok(());
        }
    }
    Err(unavailable(&format!(
        "node {id} has not confirmed support for large managed archives"
    )))
}

pub(crate) async fn check_site_ingress(
    tx: &DatabaseTransaction,
    agents: &super::AgentRegistry,
    site: &site::Model,
) -> Result<(), crate::api::error::ApiError> {
    if site.ingress_port.is_none() {
        return Ok(());
    }
    let assignments = effective_agents(tx, site).await?;
    if assignments.is_empty() {
        return Err(unavailable("active custom ingress requires a node serving this site"));
    }
    for assignment in assignments {
        check_agent_site(tx, agents, assignment, site).await?;
    }
    Ok(())
}

pub(crate) async fn check_assigned_ingress(
    tx: &impl ConnectionTrait,
    agents: &super::AgentRegistry,
    site_id: Uuid,
    owner: Uuid,
    port: i32,
    protocol: &str,
    active: bool,
    static_content: bool,
    large_archive: bool,
    target_tags: &[String],
) -> Result<(), crate::api::error::ApiError> {
    // A restore may re-create a site that has no current listener rows.
    let assignments = tx.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT a.id FROM agents a JOIN api_keys k ON k.id=a.api_key_id WHERE k.user_id=$2
         AND (cardinality(k.permissions)=0 OR 'agent'=ANY(k.permissions)) AND (k.expires_at IS NULL OR k.expires_at>now())
         AND EXISTS(SELECT FROM users u WHERE u.id=k.user_id AND NOT u.disabled)
         AND site_delivery_matches(a.site_scope,a.site_id,a.tags,$1,$4,
             EXISTS(SELECT FROM agent_sites n WHERE n.agent_id=a.id AND n.site_id=$1))
         AND ($3 OR (a.site_scope='selected' AND cardinality($4::text[])=0) OR EXISTS
             (SELECT FROM managed_config_generations g WHERE g.agent_id=a.id AND g.session_id IS NOT NULL))
         ORDER BY a.id",
        [site_id.into(), owner.into(), (static_content && (active || large_archive)).into(), target_tags.to_vec().into()])).await?;

    if active && assignments.is_empty() {
        return Err(unavailable(
            "active custom ingress requires a node serving this site",
        ));
    }
    for row in assignments {
        let id = row.try_get("", "id")?;
        if large_archive {
            require_large_capability(tx, agents, id).await?;
        }
        check_agent_ingress(tx, agents, id, owner, port, protocol).await?;
    }
    Ok(())
}

async fn visible_sites(
    tx: &DatabaseTransaction,
    row: &agent::Model,
    owner_id: Uuid,
) -> Result<Vec<site::Model>, BuildError> {
    let mut sites = super::agent_site_query(row)
        .filter(site::Column::UserId.eq(owner_id))
        .order_by_asc(site::Column::Domain)
        .order_by_asc(site::Column::IngressPort)
        .order_by_asc(site::Column::Id)
        .all(tx)
        .await?;
    sites.retain(|row| row.ingress_port.is_none() || row.status == site_status::ACTIVE);
    Ok(sites)
}

async fn authority_epoch(tx: &DatabaseTransaction) -> Result<Uuid, DbErr> {
    tx.query_one_raw(Statement::from_string(
        DbBackend::Postgres,
        "SELECT epoch FROM managed_config_authority WHERE id = 1 FOR SHARE",
    ))
    .await?
    .ok_or_else(|| {
        DbErr::Custom("managed configuration authority is missing".into())
    })?
    .try_get_by_index(0)
}

/// Serialize the read-or-create registration for a key/hostname across replicas.
/// A hash collision only serializes unrelated registrations.
pub(super) async fn lock_registration(
    tx: &DatabaseTransaction,
    key_id: Uuid,
    hostname: &str,
) -> Result<(), DbErr> {
    tx.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
        [format!("pingwaf-register:{key_id}:{hostname}").into()],
    ))
    .await?;
    Ok(())
}

pub(super) async fn register_session(
    tx: &DatabaseTransaction,
    agent_id: Uuid,
    session_id: Option<Uuid>,
) -> Result<(), DbErr> {
    let sql = if session_id.is_some() {
        "INSERT INTO managed_config_generations (agent_id, session_id)
         VALUES ($1, $2) ON CONFLICT (agent_id) DO UPDATE SET session_id = $2"
    } else {
        "UPDATE managed_config_generations SET session_id = $2
         WHERE agent_id = $1 AND session_id IS NOT NULL"
    };
    tx.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        sql,
        [agent_id.into(), session_id.into()],
    ))
    .await?;
    Ok(())
}

pub(crate) async fn current_session(
    db: &impl ConnectionTrait,
    agent_id: Uuid,
) -> Result<Option<Uuid>, DbErr> {
    let row = db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT session_id FROM managed_config_generations WHERE agent_id = $1",
        [agent_id.into()],
    ))
    .await?;
    match row {
        Some(row) => row.try_get_by_index(0),
        None => Ok(None),
    }
}

async fn allocate_generation(
    tx: &DatabaseTransaction,
    agent_id: Uuid,
    session_id: Uuid,
) -> Result<i64, BuildError> {
    tx.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE managed_config_generations SET generation = generation + 1
         WHERE agent_id = $1 AND session_id = $2
         RETURNING generation",
        [agent_id.into(), session_id.into()],
    ))
    .await?
    .ok_or(BuildError::Forbidden)?
    .try_get_by_index(0)
    .map_err(Into::into)
}

#[cfg(test)]
pub(super) async fn check_postgres(
    db: &DatabaseConnection,
    service: &super::ControlPlaneService,
    raw_key: &str,
    key_id: Uuid,
    default: &site::Model,
    custom: &site::Model,
) {
    use pingwaf_proto::{
        GetManagedSnapshotRequest, GetSiteConfigRequest,
        MANAGED_PROTOCOL_VERSION, ManagedSiteConfig, RegisterAgentRequest,
        SyncRulesRequest, control_plane_server::ControlPlane,
    };
    use tonic::{Code, Request};

    let register = |version| async move {
        service
            .register_agent(Request::new(RegisterAgentRequest {
                hostname: "managed-test".into(),
                api_key: raw_key.into(),
                managed_protocol_version: version,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner()
    };
    let fetch = |token: String| async move {
        service
            .get_managed_snapshot(Request::new(GetManagedSnapshotRequest {
                supports_site_handlers: false,
                supports_site_archives: false,
                supports_page_integrity: false,
                supports_dynamic_pages: false,
                supports_panel_listeners: false,
                supports_large_site_archives: false,
                supports_compact_ip_groups: false,
                agent_token: token,
            }))
            .await
            .map(tonic::Response::into_inner)
    };
    let unauthorized = register(MANAGED_PROTOCOL_VERSION + 1).await;
    assert_eq!(unauthorized.managed_protocol_version, 0);
    assert_eq!(
        fetch(unauthorized.agent_token.clone())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let managed = register(MANAGED_PROTOCOL_VERSION).await;
    assert_eq!(managed.managed_protocol_version, MANAGED_PROTOCOL_VERSION);
    assert_eq!(managed.agent_id, unauthorized.agent_id);
    assert!(managed.initial_config.is_none());
    let token = managed.agent_token;
    let id = Uuid::parse_str(&managed.agent_id).unwrap();
    let pull_legacy = |agent_token| async {
        service
            .get_site_config(Request::new(GetSiteConfigRequest {
                agent_token,
                ..Default::default()
            }))
            .await
    };
    assert_eq!(
        pull_legacy(token.clone()).await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        pull_legacy(unauthorized.agent_token)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        service
            .sync_rules(Request::new(SyncRulesRequest {
                agent_token: token.clone(),
                ..Default::default()
            }))
            .await
            .err()
            .unwrap()
            .code(),
        Code::FailedPrecondition
    );
    let decode = |snapshot: &ManagedSnapshot| {
        assert_eq!(
            snapshot.config_hash,
            hex::encode(Sha256::digest(&snapshot.config))
        );
        assert!(Uuid::parse_str(&snapshot.authority_epoch).is_ok());
        ManagedSiteConfig::decode(snapshot.config.as_slice()).unwrap()
    };
    let first = fetch(token.clone()).await.unwrap();
    assert_eq!(
        first.lease_seconds,
        pingwaf_proto::MAX_MANAGED_LEASE_SECONDS
    );
    let session = Uuid::parse_str(&first.session_id).unwrap();
    assert_eq!(first.session_id, managed.managed_session_id);
    let effective = heartbeat_scope(db, id, session).await.unwrap();
    assert!(effective.contains(&default.id));
    assert!(effective.contains(&custom.id));
    assert_eq!(first.generation, 1);
    let config = decode(&first);
    assert_eq!(config.sites.len(), 1);
    assert_eq!(
        config.sites[0].site.as_ref().unwrap().id,
        default.id.to_string()
    );

    // Missing settings behave like the legacy defaults in a read-only
    // transaction. Start that view before another connection changes a row.
    db.execute_unprepared("DELETE FROM cache_settings; DELETE FROM origin_settings; DELETE FROM log_retention_settings;")
        .await.unwrap();
    let read = db
        .begin_with_config(
            Some(IsolationLevel::RepeatableRead),
            Some(sea_orm::AccessMode::ReadOnly),
        )
        .await
        .unwrap();
    let old_rows = visible_sites(
        &read,
        &authorize(&read, id).await.unwrap().0,
        default.user_id,
    )
    .await
    .unwrap();
    db.execute_unprepared("INSERT INTO origin_settings (id, verify_cert, updated_at) VALUES (1, true, now())").await.unwrap();
    let old = assemble_managed_config(&read, &old_rows).await.unwrap();
    let old_bundle =
        old.sites[0].site.as_ref().unwrap().rules.as_ref().unwrap();
    assert_eq!(old_bundle.origin_verify_cert, Some(false));
    assert_eq!(
        old_bundle.global_cache.as_ref().unwrap().max_file_size_mb,
        Some(16)
    );
    assert_eq!(
        old_bundle
            .log_settings
            .as_ref()
            .unwrap()
            .skip_static_access_logs,
        Some(true)
    );
    read.commit().await.unwrap();
    let latest = fetch(token.clone()).await.unwrap();
    assert_eq!(
        decode(&latest).sites[0]
            .site
            .as_ref()
            .unwrap()
            .rules
            .as_ref()
            .unwrap()
            .origin_verify_cert,
        Some(true)
    );

    let exec = |sql: &'static str, values: Vec<sea_orm::Value>| async move {
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            values,
        ))
        .await
        .unwrap();
    };
    let ready = db
        .begin_with_config(Some(IsolationLevel::RepeatableRead), None)
        .await
        .unwrap();
    assert_eq!(current_session(&ready, id).await.unwrap(), Some(session));
    exec(
        "UPDATE agents SET site_scope = 'selected' WHERE id = $1",
        vec![id.into()],
    )
    .await;
    exec(
        "INSERT INTO agent_sites (agent_id, site_id) VALUES ($1, $2)",
        vec![id.into(), custom.id.into()],
    )
    .await;
    exec(
        "UPDATE sites SET status = 'active' WHERE id = $1",
        vec![custom.id.into()],
    )
    .await;
    let registry = super::AgentRegistry::new();
    let (sender, _rx) = tokio::sync::mpsc::channel(1);
    let (stream, _) = registry.connect_session(id, sender, Some(session)).await;
    let tx = db.begin().await.unwrap();
    assert_eq!(
        check_site_ingress(&tx, &registry, custom)
            .await
            .unwrap_err()
            .code(),
        "site.ingress_unavailable"
    );
    let mut bound = pingwaf_proto::IngressListeners {
        supports_directory_import: false,
        supports_large_site_archives: false,
        panel: None,
        supports_site_handlers: false,
                supports_site_archives: false,
        static_directories: Default::default(),
            prepared_directories: Vec::new(),
            static_root_registry: None,
        dynamic_bind: false,
        listeners: vec![pingwaf_proto::IngressListenerStatus {
            port: 81,
            protocol: pingwaf_proto::IngressProtocol::Http as i32,
            state: pingwaf_proto::IngressBindState::Bound as i32,
        }],
    };
    assert!(
        ingress_agent_options(&tx, &registry, custom.user_id, Some(custom.id))
            .await
            .unwrap()
            .is_empty()
    );
    registry.record_ingress(id, stream, Some(&bound)).await;
    assert!(ingress_agent_options(&tx, &registry, custom.user_id, Some(custom.id)).await.unwrap().is_empty());
    assert!(check_site_ingress(&tx, &registry, custom).await.is_err());
    bound.dynamic_bind = true;
    bound.panel = Some(pingwaf_proto::PanelListenerReport {
        infrastructure_ports: vec![9443],
        desired_generation: 1,
        applied_generation: 1,
        policy_revision: 0,
        sockets: vec![pingwaf_proto::PanelSocketStatus {
            address: "127.0.0.1".into(), listener: Some(bound.listeners[0]), error: String::new(),
        }],
    });
    registry.record_ingress(id, stream, Some(&bound)).await;
    let options = ingress_agent_options(&tx, &registry, custom.user_id, Some(custom.id))
        .await
        .unwrap();
    assert_eq!(options.len(), 1);
    assert_eq!(options[0].id, id);
    assert_eq!(options[0].listeners, [(81, "http")]);
    assert!(options[0].unavailable_ports.contains(&9443));
    assert!(check_agent_ingress(&tx, &registry, id, custom.user_id, 9443, "https").await.is_err());
    assert!(
        ingress_agent_options(&tx, &registry, Uuid::new_v4(), None)
            .await
            .unwrap()
            .is_empty()
    );
    check_site_ingress(&tx, &registry, custom).await.unwrap();
    // A legacy archive-capable agent can join an all-scope installation after a
    // large release has been committed, or reconnect with an older binary.
    // Keep its ordinary site serving, with an explicit block on this release.
    let mixed = tx.begin().await.unwrap();
    let size = pingwaf_content::MAX_UPLOAD + 1;
    let archive = vec![0u8; size];
    let digest = hex::encode(Sha256::digest(&archive));
    mixed.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
    "INSERT INTO static_releases(site_id,digest,archive) VALUES($1,$2,$3)",[custom.id.into(),digest.clone().into(),archive.into()])).await.unwrap();
    mixed.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
    "UPDATE sites SET site_handler=jsonb_build_object('kind','zip','digest',$2::text) WHERE id=$1",
    [custom.id.into(),digest.into()])).await.unwrap();
    mixed
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE agents SET site_scope='all',site_id=NULL WHERE id=$1",
            [id.into()],
        ))
        .await
        .unwrap();
    let large_site = site::Entity::find_by_id(custom.id)
        .one(&mixed)
        .await
        .unwrap()
        .unwrap();
    let mut mixed_inventory = bound.clone();
    mixed_inventory.supports_site_handlers = true;
    mixed_inventory.supports_site_archives = true;
    for supports_large in [false, true, false] {
        mixed_inventory.supports_large_site_archives = supports_large;
        registry
            .record_ingress(id, stream, Some(&mixed_inventory))
            .await;
        let snapshot = build_in_view(
            &mixed,
            id,
            session,
            true,
            true,
            true,
            true,
            true,
            supports_large,
            false,
        )
        .await
        .unwrap();
        let site_ids: Vec<_> = decode(&snapshot)
            .sites
            .into_iter()
            .map(|s| s.site.unwrap().id)
            .collect();
        assert!(site_ids.contains(&default.id.to_string()));
        assert_eq!(site_ids.contains(&custom.id.to_string()), supports_large);
        assert_eq!(
            check_agent_site(&mixed, &registry, id, &large_site)
                .await
                .is_ok(),
            supports_large
        );
        if !supports_large {
            let view = site_deployment(&mixed, &registry, &large_site)
                .await
                .unwrap();
            assert_eq!(
                view.nodes
                    .iter()
                    .find(|node| node.id == id)
                    .unwrap()
                    .failure_code
                    .as_deref(),
                Some("large_archive_unsupported"),
                "{}",
                serde_json::to_string(&view).unwrap()
            );
        }
    }
    // The fixture's second, legacy all-scope peer has a single-site binding
    // but no managed session. It is a target even though the listener view
    // omits it. Both standard static and large releases must keep the old
    // configuration when this target cannot confirm its required capability.
    mixed_inventory.supports_large_site_archives = true;
    registry
        .record_ingress(id, stream, Some(&mixed_inventory))
        .await;
    let targets = effective_agents(&mixed, &large_site).await.unwrap();
    assert!(targets.contains(&id) && targets.len() > 1);
    let view = site_deployment(&mixed, &registry, &large_site)
        .await
        .unwrap();
    assert!(view.nodes.iter().any(|node| node.id != id
        && node.state == "unknown"
        && node.failure_code.as_deref()
            == Some("large_archive_capability_unknown")));
    assert!(
        check_large_site_targets(&mixed, &registry, &large_site)
            .await
            .is_err()
    );
    assert!(
        check_site_ingress(&mixed, &registry, &large_site)
            .await
            .is_err()
    );
    assert!(
        check_assigned_ingress(
            &mixed,
            &registry,
            custom.id,
            custom.user_id,
            81,
            "http",
            true,
            true,
            true,
            &[],
        )
        .await
        .is_err()
    );
    let standard_digest = hex::encode(Sha256::digest([1u8]));
    mixed.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "INSERT INTO static_releases(site_id,digest,archive) VALUES($1,$2,$3)",
        [custom.id.into(),standard_digest.clone().into(),vec![1u8].into()])).await.unwrap();
    mixed.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE sites SET site_handler=jsonb_build_object('kind','zip','digest',$2::text) WHERE id=$1",
        [custom.id.into(),standard_digest.into()])).await.unwrap();
    let standard_site = site::Entity::find_by_id(custom.id)
        .one(&mixed)
        .await
        .unwrap()
        .unwrap();
    assert!(
        check_site_ingress(&mixed, &registry, &standard_site)
            .await
            .is_err()
    );
    assert!(
        check_assigned_ingress(
            &mixed,
            &registry,
            custom.id,
            custom.user_id,
            81,
            "http",
            true,
            true,
            false,
            &[],
        )
        .await
        .is_err()
    );
    let mut directory = standard_site.clone();
    let fingerprint = "b".repeat(64);
    directory.site_handler = Some(
        serde_json::json!({"kind":"static","digest":&fingerprint,"directory_id":"docs"}),
    );
    mixed_inventory
        .static_directories
        .insert("docs".into(), fingerprint);
    registry
        .record_ingress(id, stream, Some(&mixed_inventory))
        .await;
    assert!(
        check_site_ingress(&mixed, &registry, &directory)
            .await
            .is_err()
    );
    mixed
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE agents SET site_scope='selected',site_id=NULL WHERE id<>$1",
            [id.into()],
        ))
        .await
        .unwrap();
    assert_eq!(
        effective_agents(&mixed, &standard_site).await.unwrap(),
        [id]
    );
    check_site_ingress(&mixed, &registry, &standard_site)
        .await
        .unwrap();
    check_site_ingress(&mixed, &registry, &directory)
        .await
        .unwrap();
    mixed.rollback().await.unwrap();
    registry.record_ingress(id, stream, Some(&bound)).await;
    assert!(
        check_agent_ingress(&tx, &registry, id, custom.user_id, 81, "https")
            .await
            .is_err()
    );
    let stored = site::Entity::find_by_id(custom.id)
        .one(&tx)
        .await
        .unwrap()
        .unwrap();
    let initial = site_deployment(&tx, &registry, &stored).await.unwrap();
    assert_eq!(initial.nodes.len(), 1);
    assert_eq!(initial.nodes[0].state, "unknown");
    let wanted = initial.desired_revision.unwrap();
    let mut report = pingwaf_proto::ManagedApplyReport {
        endpoint_results: Vec::new(),
        applied_config_hash: String::new(),
        received_sites: Vec::new(),
        session_id: session.to_string(),
        authority_epoch: first.authority_epoch.clone(),
        generation: 1,
        sites: vec![pingwaf_proto::ManagedSiteApplication {
                    failure_code: String::new(),
            site_id: custom.id.to_string(),
            site_revision: wanted.clone(),
            ingress: Some(pingwaf_proto::SiteIngress {
                port: 81,
                protocol: pingwaf_proto::IngressProtocol::Http as i32,
            }),
        }],
    };
    for (epoch, revision, state) in [
        (first.authority_epoch.clone(), wanted.clone(), "applied"),
        (first.authority_epoch.clone(), "ff".repeat(32), "pending"),
        (Uuid::new_v4().to_string(), wanted.clone(), "unknown"),
    ] {
        report.authority_epoch = epoch;
        report.sites[0].site_revision = revision;
        registry
            .record_application(
                id,
                stream,
                Some(session),
                &[custom.id],
                Some(&report),
            )
            .await;
        let view = site_deployment(&tx, &registry, &stored).await.unwrap();
        assert_eq!(view.nodes[0].state, state);
        assert_eq!(view.nodes[0].bound, Some(true));
    }
    report.authority_epoch = first.authority_epoch.clone();
    report.sites[0].site_revision = wanted.clone();
    report.received_sites = std::mem::take(&mut report.sites);
    registry
        .record_application(
            id,
            stream,
            Some(session),
            &[custom.id],
            Some(&report),
        )
        .await;
    let received = site_deployment(&tx, &registry, &stored).await.unwrap();
    assert_eq!(received.nodes[0].state, "received");
    assert!(received.nodes[0].applied_revision.is_none());
    let (sender, _rx) = tokio::sync::mpsc::channel(1);
    let (replacement, _) = registry
        .connect_session(id, sender, Some(Uuid::new_v4()))
        .await;
    registry.record_ingress(id, replacement, Some(&bound)).await;
    assert!(
        ingress_agent_options(&tx, &registry, custom.user_id, Some(custom.id))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(check_site_ingress(&tx, &registry, custom).await.is_err());
    tx.commit().await.unwrap();
    let assigned = fetch(token.clone()).await.unwrap();
    assert_eq!(heartbeat_scope(db, id, session).await.unwrap(), [custom.id]);
    let row = service.authorize(&token).await.unwrap();
    assert!(
        service
            .legacy_delivery_sites(&row)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(assigned.generation > latest.generation);
    assert_eq!(assigned.authority_epoch, first.authority_epoch);
    let config = decode(&assigned);
    let repeated = fetch(token.clone()).await.unwrap();
    assert_eq!(config.sites[0].site_revision, wanted);
    assert_eq!(config.sites[0].site_revision.len(), 64);
    assert_eq!(
        config.sites[0].site_revision,
        decode(&repeated).sites[0].site_revision
    );
    assert_eq!(config.sites.len(), 1);
    assert_eq!(config.sites[0].ingress.as_ref().unwrap().port, 81);
    let site = config.sites[0].site.as_ref().unwrap();
    assert_eq!(site.id, custom.id.to_string());
    assert!(site.rules.as_ref().unwrap().site_policies.is_empty());
    super::visitor_auth::check_managed_password_postgres(
        service, &token, raw_key, id, default, custom,
    )
    .await;
    let Err(BuildError::Storage(stale)) =
        build_in_view(&ready, id, session, false, false, false, false, false, false, false).await
    else {
        panic!("a stale view must not get a generation after newer content");
    };
    assert!(is_serialization_failure(&stale), "{stale}");
    ready.rollback().await.unwrap();

    // Inject a storage error after authorization. No partial bundle or new
    // generation can leave the transaction.
    db.execute_unprepared(
        "ALTER TABLE origin_settings RENAME TO origin_settings_test_hidden",
    )
    .await
    .unwrap();
    let failed = fetch(token.clone()).await.unwrap_err();
    db.execute_unprepared(
        "ALTER TABLE origin_settings_test_hidden RENAME TO origin_settings",
    )
    .await
    .unwrap();
    assert_eq!(failed.code(), Code::Internal);
    exec(
        "UPDATE sites SET status = 'paused' WHERE id = $1",
        vec![custom.id.into()],
    )
    .await;
    let revoked = fetch(token.clone()).await.unwrap();
    assert!(heartbeat_scope(db, id, session).await.unwrap().is_empty());
    assert_eq!(revoked.generation, repeated.generation + 1);
    assert!(decode(&revoked).sites.is_empty());
    exec(
        "UPDATE api_keys SET expires_at = now() WHERE id = $1",
        vec![key_id.into()],
    )
    .await;
    assert_eq!(
        fetch(token.clone()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    exec(
        "UPDATE api_keys SET expires_at = NULL WHERE id = $1",
        vec![key_id.into()],
    )
    .await;

    let next = register(MANAGED_PROTOCOL_VERSION).await;
    assert_eq!(next.agent_id, id.to_string());
    assert_eq!(
        heartbeat_scope(db, id, session).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    assert_eq!(
        service.authorize(&token).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    assert_eq!(
        fetch(token).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    let renewed = fetch(next.agent_token.clone()).await.unwrap();
    assert_ne!(renewed.session_id, first.session_id);
    assert_eq!(renewed.generation, revoked.generation + 1);
    check_stream(db, id, &next.agent_token, &register).await;
    assert_eq!(
        fetch(next.agent_token).await.unwrap_err().code(),
        Code::PermissionDenied
    );
}

#[cfg(test)]
async fn check_stream<F, Fut>(
    db: &DatabaseConnection,
    id: Uuid,
    agent_token: &str,
    register: &F,
) where
    F: Fn(u32) -> Fut,
    Fut: std::future::Future<Output = pingwaf_proto::RegisterAgentResponse>,
{
    use pingwaf_proto::{
        AgentHeartbeat, control_plane_client::ControlPlaneClient,
        control_plane_server::ControlPlaneServer, server_command::Payload,
    };
    use tokio::{
        net::TcpListener,
        sync::mpsc,
        time::{Duration, timeout},
    };
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};

    // A separate service and registry share only the database with the
    // registration endpoint. The network namespace only has loopback.
    let stream_registry = super::AgentRegistry::new();
    let service = super::ControlPlaneService::new(
        db.clone(),
        std::sync::Arc::new(crate::config::ServerConfig::default()),
        stream_registry.clone(),
        None,
        super::CacheStatusRegistry::new(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(ControlPlaneServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    let result = timeout(Duration::from_secs(8), async {
        let mut client = ControlPlaneClient::connect(endpoint).await.unwrap();
        let heartbeat = AgentHeartbeat {
            agent_id: id.to_string(),
            agent_token: agent_token.into(),
            config_hash: "not-an-applied-snapshot".into(),
            last_config_sync_at: super::config::now_timestamp(),
            ..Default::default()
        };
        let (tx, rx) = mpsc::channel(1);
        tx.send(heartbeat.clone()).await.unwrap();
        let mut stream = client
            .heartbeat(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        assert!(
            super::repush_agent_config(db, &stream_registry, id)
                .await
                .unwrap()
        );
        assert!(matches!(
            stream.message().await.unwrap().unwrap().payload,
            Some(Payload::ManagedConfigChanged(_))
        ));
        let legacy = register(0).await;
        assert_eq!(legacy.agent_id, id.to_string());
        assert!(legacy.managed_session_id.is_empty());
        assert!(legacy.initial_config.is_some());
        tx.send(heartbeat).await.unwrap();
        assert!(stream.message().await.unwrap().is_none());
        assert!(!stream_registry.is_connected(&id).await);
        let row = agent::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap();
        assert!(row.config_hash.is_none());
        assert!(row.last_config_sync_at.is_none());
    })
    .await;
    server.abort();
    result.expect("managed stream round trip timed out");
}
