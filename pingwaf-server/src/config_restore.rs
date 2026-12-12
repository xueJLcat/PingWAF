//! Restore planning and transactional application for configuration snapshots.
//!
//! Preparation performs every read and validation before a single row is
//! deleted. Application then uses `jsonb_populate_recordset`, so every restored
//! column is actually written and new database columns follow the same path.

mod certificates;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use sea_orm::{
    ConnectionTrait, DatabaseTransaction, DbErr, Statement, Value as DbValue,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::capabilities::{
    attached_scope_requirements, path_exception_requirements,
    site_agents_below, ScopeRequirement,
};
use crate::api::error::ApiError;
use crate::api::validation::{
    check_path_exception_fields, check_rule_fields, RuleRowFix,
};
use crate::config_catalog::{
    merge_shallow, normalise_tables, query_rows, rows_for, spec_for,
    tables_for_schema, Filter, TableSpec, VersionScope,
};

/// Errors [`prepare_restore`] can produce.
///
/// The distinction exists for DR-03: a capability rejection must reach the
/// operator as a `400 BadRequest` (a validation outcome, exactly like the
/// write-path gate in `api/capabilities.rs`), while everything else stays a
/// storage error. Callers that only carry `DbErr` (the rollback path in
/// `config_history.rs`) convert a rejection into `DbErr::Custom`, which still
/// aborts the transaction before any row is written.
#[derive(Debug)]
pub enum RestoreError {
    Db(DbErr),
    /// The snapshot carries a scope the current agent fleet cannot execute.
    /// The message names the site, the agent, its version and the missing
    /// capability; no row has been written when this is returned.
    AgentTooOld(String),
    CertificateConflict(String),
    Ingress(ApiError),
}

const MATCHING_CERTIFICATE_KEY_REQUIRED: &str =
    "This certificate needs its matching private key. Restore an encrypted backup containing the certificate and its matching private key.";

impl From<DbErr> for RestoreError {
    fn from(err: DbErr) -> Self {
        match err {
            DbErr::Custom(message) if message == MATCHING_CERTIFICATE_KEY_REQUIRED => {
                Self::CertificateConflict(message)
            },
            other => Self::Db(other),
        }
    }
}

impl From<RestoreError> for DbErr {
    fn from(err: RestoreError) -> Self {
        match err {
            RestoreError::Ingress(err) => DbErr::Custom(err.to_string()),
            RestoreError::Db(db_err) => db_err,
            RestoreError::AgentTooOld(message) | RestoreError::CertificateConflict(message) => DbErr::Custom(message),
        }
    }
}

impl From<RestoreError> for ApiError {
    fn from(err: RestoreError) -> Self {
        match err {
            RestoreError::Ingress(err) => err,
            RestoreError::Db(db_err) => {
                crate::api::sites::map_site_domain_conflict(db_err)
            },
            RestoreError::AgentTooOld(message) => Self::BadRequest(message),
            RestoreError::CertificateConflict(message) => Self::Conflict(message),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RestoreOptions {
    /// Used only when a restored site refers to an owner that no longer exists.
    pub default_owner_id: Option<Uuid>,
    /// Full deployment restore may remove sites absent from the snapshot.
    /// Ordinary site/global rollback never enables this.
    pub prune_sites: bool,
    /// Ordinary same-instance rollback keeps the current owner. A full backup
    /// restore clears this so the snapshot's ownership is restored when the
    /// original user still exists.
    pub preserve_site_owners: bool,
    /// Stored backup whose local ZIP attachments are available to this restore.
    pub source_backup_id: Option<Uuid>,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self {
            default_owner_id: None,
            prune_sites: false,
            preserve_site_owners: true,
            source_backup_id: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TableChange {
    pub before: usize,
    pub after: usize,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
}

#[derive(Debug)]
pub struct PreparedTable {
    pub spec: &'static TableSpec,
    pub rows: Vec<Value>,
    pub change: TableChange,
}

#[derive(Debug)]
pub struct RestorePlan {
    pub scope: VersionScope,
    source_backup_id: Option<Uuid>,
    pub(crate) state_digest: String,
    pub tables: Vec<PreparedTable>,
    changed_owned_certificates: Vec<Uuid>,
    pub prune_site_ids: Vec<Uuid>,
    pub owner_changes: Vec<Value>,
    pub warnings: Vec<String>,
    /// DR32-07: rows dropped by [`sanitise_restored_row`] because they fail
    /// the current write-path validation. A skipped row means the restored
    /// state is *not* what the snapshot ran, so the count travels with the
    /// plan, the report and the completion log instead of being silent.
    pub skipped_rows: usize,
}

#[derive(Debug, Default)]
pub struct RestoreReport {
    pub rows_by_table: BTreeMap<String, usize>,
    pub shared_certificate_sites: Vec<Uuid>,
    pub warnings: Vec<String>,
    /// DR32-07: how many snapshot rows were skipped as invalid. Mirrored
    /// from [`RestorePlan::skipped_rows`] so the API response carries it.
    pub skipped_rows: usize,
}

fn quote_ident(identifier: &str) -> String {
    format!("\"{identifier}\"")
}

fn statement<C: ConnectionTrait>(
    db: &C,
    sql: impl Into<String>,
    values: Vec<DbValue>,
) -> Statement {
    Statement::from_sql_and_values(
        db.get_database_backend(),
        sql.into(),
        values,
    )
}

#[derive(Debug, Clone)]
struct ColumnInfo {
    nullable: bool,
    default: Option<Value>,
}

async fn columns_for<C: ConnectionTrait>(
    db: &C,
    table: &str,
) -> Result<BTreeMap<String, ColumnInfo>, DbErr> {
    let rows = db
        .query_all_raw(statement(
            db,
            "SELECT column_name, is_nullable, column_default \
             FROM information_schema.columns \
             WHERE table_schema = 'public' AND table_name = $1 \
             ORDER BY ordinal_position",
            vec![table.into()],
        ))
        .await?;
    if rows.is_empty() {
        return Err(DbErr::Custom(format!(
            "configuration table {table} does not exist"
        )));
    }
    let mut columns = BTreeMap::new();
    for row in rows {
        let name = row.try_get::<String>("", "column_name")?;
        let nullable = row.try_get::<String>("", "is_nullable")? == "YES";
        let expression = row.try_get::<Option<String>>("", "column_default")?;
        let default = match expression {
            Some(expression) if !expression.starts_with("NULL::") => {
                // The expression comes from PostgreSQL's own catalog, not from
                // the uploaded document, and is evaluated to a JSON value of
                // the correct type (bool, number, string, jsonb or timestamp).
                let value = db
                    .query_one_raw(statement(
                        db,
                        format!("SELECT to_jsonb({expression}) AS value"),
                        Vec::new(),
                    ))
                    .await?
                    .ok_or_else(|| {
                        DbErr::Custom(
                            "default expression returned no row".into(),
                        )
                    })?
                    .try_get::<Value>("", "value")?;
                Some(value)
            },
            _ => None,
        };
        columns.insert(name, ColumnInfo { nullable, default });
    }
    Ok(columns)
}

fn json_key(row: &Value, key: &str) -> Option<String> {
    row.get(key).map(|value| match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    })
}

fn required_secret(table: &str, field: &str, row: &Value) -> bool {
    match (table, field) {
        ("site_basic_auth", "credentials")
        | ("site_oidc", "cookie_secret")
        | ("site_visitors", "password_hash")
        | ("notification_channels", "config")
        | ("oidc_providers", "client_secret")
        | ("site_certificates", "key_pem")
        | ("control_plane_certificates", "key_pem") => true,
        ("site_ssl", "key_pem") => row.get("cert_pem").is_some_and(Value::is_string),
        _ => false,
    }
}

fn is_certificate_table(table: &str) -> bool {
    matches!(
        table,
        "site_ssl"
            | "site_certificates"
            | "mtls_cas"
            | "mtls_client_certificates"
            | "control_plane_certificates"
    )
}

async fn user_exists<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
) -> Result<bool, DbErr> {
    Ok(db
        .query_one_raw(statement(
            db,
            "SELECT 1 AS present FROM users WHERE id = $1",
            vec![id.into()],
        ))
        .await?
        .is_some())
}

fn uuid_field(row: &Value, field: &str) -> Option<Uuid> {
    row.get(field)
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
}

async fn merge_row<C: ConnectionTrait>(
    db: &C,
    spec: &TableSpec,
    schema: i64,
    mut row: Value,
    live: &HashMap<String, Value>,
    options: &RestoreOptions,
    columns: &BTreeMap<String, ColumnInfo>,
) -> Result<Value, DbErr> {
    let base = spec
        .key
        .and_then(|key| json_key(&row, key))
        .and_then(|key| live.get(&key));

    for field in spec.secrets {
        let explicitly_null = row.get(*field).is_some_and(Value::is_null);
        // `key_pem` is nullable on certificate tables: an explicit null can
        // mean "this certificate has no private key", which is a valid state
        // to restore. Non-nullable key columns are still rejected by the
        // column validation below.
        if explicitly_null && *field == "key_pem" {
            continue;
        }
        if explicitly_null && required_secret(spec.name, field, &row) {
            return Err(DbErr::Custom(format!(
                "{}.{field} cannot be restored as an explicit null secret",
                spec.name
            )));
        }
        let missing = row.get(*field).is_none_or(Value::is_null);
        if !missing {
            continue;
        }
        if *field == "key_pem" && is_certificate_table(spec.name) {
            // A redacted key can follow its matching live certificate. An
            // explicitly cleared certificate must drop that inherited key.
            match (row.get("cert_pem"), base) {
                (Some(Value::Null), _) => row["key_pem"] = Value::Null,
                (Some(Value::String(cert)), current) if !cert.trim().is_empty() => {
                    let has_key = current.and_then(|live| live["key_pem"].as_str())
                        .is_some_and(|key| !key.trim().is_empty());
                    let matching_cert = current.and_then(|live| live["cert_pem"].as_str()) == Some(cert.as_str());
                    if (has_key && !matching_cert) || (!has_key && required_secret(spec.name, field, &row)) {
                        return Err(DbErr::Custom(MATCHING_CERTIFICATE_KEY_REQUIRED.into()));
                    }
                },
                (Some(cert), Some(live)) if live["key_pem"].is_string() && Some(cert) != live.get("cert_pem") => {
                    return Err(DbErr::Custom(format!("{} contains an invalid certificate PEM", spec.name)));
                },
                _ => {},
            }
        }
        if base.is_none() && required_secret(spec.name, field, &row) {
            return Err(DbErr::Custom(format!(
                "{}.{} cannot be restored without its secret; use an encrypted backup",
                spec.name, field
            )));
        }
    }

    if schema == 1 {
        if spec.name == "site_upstreams" && row.get("name").is_none() {
            row["name"] = json!("");
        }
        if spec.name == "cache_rules" && row.get("disk_quota_mb").is_none() {
            row["disk_quota_mb"] = json!(0);
        }
    }

    let mut merged = base.cloned().unwrap_or_else(|| json!({}));
    merge_shallow(&mut merged, &row);
    if let Some(object) =
        merged.as_object_mut().filter(|_| spec.name == "sites")
    {
        // Legacy snapshots (and current default sites) omit the ingress
        // fields; restoring one must not inherit a live custom ingress.
        for field in ["ingress_port", "ingress_protocol", "site_handler"] {
            if row.get(field).is_none() {
                object.remove(field);
            }
        }
        if columns.contains_key("additional_ingresses") && row.get("additional_ingresses").is_none() {
            object.insert("additional_ingresses".into(), json!([]));
        }
        // Snapshots predating tagged delivery and per-site forwarding use
        // the same defaults as a site upgraded by the two migrations.
        for (field, default) in [("target_tags", json!([])), ("forwarded_headers", json!("append"))] {
            if columns.contains_key(field) && row.get(field).is_none() {
                object.insert(field.into(), default);
            }
        }
        // An older backup carries the effective policy in its rules and category
        // settings. Do not inherit a subsequently saved live override.
        if columns.contains_key("response_compression_enabled") && row.get("response_compression_enabled").is_none() {
            object.insert("response_compression_enabled".into(), Value::Bool(false));
        }
        if columns.contains_key("cache_enabled") && row.get("cache_enabled").is_none() {
            object.insert("cache_enabled".into(), Value::Null);
            if row.get("cache_type_policy").is_none() {
                object.insert("cache_type_policy".into(), Value::Null);
            }
        }
    }
    if matches!(spec.name, "site_ssl" | "site_upstream_pools") && columns.contains_key("pq_mode") {
        let pool = spec.name == "site_upstream_pools";
        let mode = match row.get("pq_mode") {
            None if pool => crate::models::upstream_pq_mode::INHERIT,
            None => crate::models::pq_mode::PREFER,
            Some(value) => value.as_str().unwrap_or(""),
        };
        if !(if pool { crate::models::upstream_pq_mode::is_valid(mode) } else { crate::models::pq_mode::is_valid(mode) }) {
            return Err(DbErr::Custom(format!("invalid restored {}.pq_mode", spec.name)));
        }
        merged["pq_mode"] = json!(mode);
    }
    if spec.name == "tls_settings" && ["downstream_pq_mode", "upstream_pq_mode"].iter().any(|key| {
        !merged[*key].as_str().is_some_and(crate::models::pq_mode::is_valid)
    }) {
        return Err(DbErr::Custom("invalid restored deployment TLS defaults".into()));
    }
    for (field, info) in columns {
        if merged.get(field).is_none() && schema == 1 {
            if let Some(default) = &info.default {
                merged[field] = default.clone();
            }
        }
        if merged.get(field).is_none_or(Value::is_null) && !info.nullable {
            return Err(DbErr::Custom(format!(
                "{}.{field} is required and has no safe restored value",
                spec.name
            )));
        }
    }

    match spec.name {
        "sites" => {
            let id = uuid_field(&merged, "id").ok_or_else(|| {
                DbErr::Custom("a restored site has no valid id".into())
            })?;
            if let Some(base) = base.filter(|_| options.preserve_site_owners) {
                merged["user_id"] = base["user_id"].clone();
            } else {
                let original = uuid_field(&merged, "user_id");
                let owner = match original {
                    Some(id) if user_exists(db, id).await? => Some(id),
                    _ => options.default_owner_id,
                };
                let Some(owner) = owner else {
                    return Err(DbErr::Custom(format!(
                        "site {id} needs an explicit owner mapping"
                    )));
                };
                if !user_exists(db, owner).await? {
                    return Err(DbErr::Custom(
                        "the selected default site owner does not exist".into(),
                    ));
                }
                merged["user_id"] = json!(owner);
            }
        },
        "control_plane_certificates" => {
            if let Some(base) = base {
                merged["created_by"] = base["created_by"].clone();
            } else if let Some(created_by) = uuid_field(&merged, "created_by") {
                if !user_exists(db, created_by).await? {
                    merged["created_by"] = Value::Null;
                }
            }
        },
        "site_visitors" => {
            if let Some(previous) = base
                .and_then(|value| value.get("token_version"))
                .and_then(Value::as_i64)
            {
                let restored = merged
                    .get("token_version")
                    .and_then(Value::as_i64)
                    .unwrap_or_default();
                merged["token_version"] = json!(previous.max(restored));
            }
        },
        "visitor_passkeys" => {
            if let Some(previous) = base
                .and_then(|value| value.get("counter"))
                .and_then(Value::as_i64)
            {
                let restored = merged
                    .get("counter")
                    .and_then(Value::as_i64)
                    .unwrap_or_default();
                merged["counter"] = json!(previous.max(restored));
            }
        },
        "site_upstreams" => {
            if let Some(base) = base {
                merged["health_status"] = base["health_status"].clone();
            } else {
                merged["health_status"] = json!("unknown");
            }
        },
        "ip_groups" => {
            if merged.get("group_key").and_then(Value::as_str).is_none_or(str::is_empty) {
                if let (Some(name),Some(id))=(merged["name"].as_str(),uuid_field(&merged,"id")) {
                    merged["group_key"]=json!(crate::api::ip_groups::make_group_key(name,id));
                }
            }
            if let Some(base) = base {
                for field in ["last_synced_at", "last_sync_error"] {
                    if base.get(field).is_some() {
                        merged[field] = base[field].clone();
                    }
                }
            }
        },
        _ => {},
    }
    Ok(merged)
}

fn prepared_ids(
    tables: &[PreparedTable],
    table: &str,
    field: &str,
) -> BTreeSet<String> {
    tables
        .iter()
        .find(|prepared| prepared.spec.name == table)
        .map(|prepared| {
            prepared
                .rows
                .iter()
                .filter_map(|row| json_key(row, field))
                .collect()
        })
        .unwrap_or_default()
}

async fn reference_exists<C: ConnectionTrait>(
    db: &C,
    tables: &[PreparedTable],
    table: &str,
    id: &Value,
) -> Result<bool, DbErr> {
    let wanted = match id {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    if prepared_ids(tables, table, "id").contains(&wanted) {
        return Ok(true);
    }
    if tables.iter().any(|prepared| prepared.spec.name == table) {
        // The parent table is itself being replaced, so a row that exists only
        // in the live database cannot validate a reference into the new state.
        return Ok(false);
    }
    let Some(id) = id.as_str().and_then(|raw| Uuid::parse_str(raw).ok()) else {
        return Ok(false);
    };
    let spec = spec_for(table).ok_or_else(|| {
        DbErr::Custom(format!("unknown referenced table {table}"))
    })?;
    Ok(db
        .query_one_raw(statement(
            db,
            format!(
                "SELECT 1 AS present FROM {} WHERE id = $1",
                quote_ident(spec.name)
            ),
            vec![id.into()],
        ))
        .await?
        .is_some())
}

async fn validate_references<C: ConnectionTrait>(
    db: &C,
    tables: &[PreparedTable],
) -> Result<(), DbErr> {
    validate_page_baselines(tables)?;
    for prepared in tables {
        for row in &prepared.rows {
            let mut refs = Vec::new();
            match prepared.spec.name {
                "site_oidc" => refs.push(("provider_id", "oidc_providers")),
                "visitor_site_grants" => {
                    refs.push(("visitor_id", "site_visitors"));
                    refs.push(("site_id", "sites"));
                },
                "visitor_passkeys" => {
                    refs.push(("visitor_id", "site_visitors"))
                },
                "ip_group_sites" => refs.push(("ip_group_id", "ip_groups")),
                // Certificate grants and selections are checked together
                // against the final ownership and scope.
                "rules" => refs.push(("group_id", "rule_groups")),
                "site_upstream_pools" => refs.push(("tunnel_id", "tunnel_connectors")),
                "site_upstreams" => {
                    refs.push(("pool_id", "site_upstream_pools"))
                },
                "site_routes" => {
                    refs.push(("pool_id", "site_upstream_pools"));
                    refs.push(("ip_group_id", "ip_groups"));
                },
                "mtls_client_certificates" => refs.push(("ca_id", "mtls_cas")),
                "ip_access_rules" => refs.push(("group_id", "ip_groups")),
                "api_protection_settings" => {
                    refs.push(("ip_allowlist_group_id", "ip_groups"));
                },
                "bot_protection" => {
                    refs.push(("verified_ip_group_id", "ip_groups"))
                },
                _ => {},
            }
            for (field, table) in refs {
                let Some(id) = row.get(field).filter(|value| !value.is_null())
                else {
                    continue;
                };
                if !reference_exists(db, tables, table, id).await? {
                    return Err(DbErr::Custom(format!(
                        "{}.{field} refers to a missing {table} row",
                        prepared.spec.name
                    )));
                }
            }
            if prepared.spec.name == "sites" {
                if let Some(groups) =
                    row.get("trusted_proxy_group_ids").and_then(Value::as_array)
                {
                    for id in groups {
                        if !reference_exists(db, tables, "ip_groups", id)
                            .await?
                        {
                            return Err(DbErr::Custom(
                                "sites.trusted_proxy_group_ids refers to a missing IP group"
                                    .to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_page_baselines(tables: &[PreparedTable]) -> Result<(), DbErr> {
    let Some(rules) = tables.iter().find(|t| t.spec.name == "page_integrity_rules") else {
        return Ok(());
    };
    let versions = tables.iter().find(|t| t.spec.name == "page_integrity_versions")
        .ok_or_else(|| DbErr::Custom("missing approved page versions".into()))?;
    use pingwaf_content::protection::{valid_exact_path, MAX_PROTECTED_PATHS};
    let mut rule_ids = BTreeSet::new();
    let mut paths: BTreeMap<Uuid, BTreeSet<&str>> = BTreeMap::new();
    for rule in &rules.rows {
        let site = uuid_field(rule, "site_id").ok_or_else(|| DbErr::Custom("invalid protected site ID".into()))?;
        let id = uuid_field(rule, "id").ok_or_else(|| DbErr::Custom("invalid page rule ID".into()))?;
        let path = rule["path"].as_str().filter(|p| valid_exact_path(p))
            .ok_or_else(|| DbErr::Custom("invalid protected resource path".into()))?;
        let site_paths = paths.entry(site).or_default();
        if !rule_ids.insert(id) || !site_paths.insert(path) || site_paths.len() > MAX_PROTECTED_PATHS {
            return Err(DbErr::Custom(format!("duplicate or excessive page integrity rules for site {site}")));
        }
    }
    let mut approved = BTreeSet::new();
    for row in &versions.rows {
        let rule = uuid_field(row, "rule_id").ok_or_else(|| DbErr::Custom("missing page rule ID".into()))?;
        let version = row["version"].as_i64().filter(|v| *v > 0)
            .ok_or_else(|| DbErr::Custom("invalid approved page version".into()))?;
        if !rule_ids.contains(&rule) || !approved.insert((rule, version)) {
            return Err(DbErr::Custom(format!("unknown rule or duplicate approved page version {rule}/{version}")));
        }
        let body = row["body"].as_str().and_then(|v| v.strip_prefix("\\x"))
            .filter(|s| s.len() <= 2 * pingwaf_content::protection::MAX_PAGE_BYTES)
            .and_then(|s| hex::decode(s).ok())
            .ok_or_else(|| DbErr::Custom(format!("invalid approved body for {rule}/{version}")))?;
        if row["digest"] != pingwaf_content::protection::body_digest(&body) {
            return Err(DbErr::Custom(format!("approved page digest differs for {rule}/{version}")));
        }
    }
    for row in &rules.rows {
        let id = uuid_field(row, "id").ok_or_else(|| DbErr::Custom("missing page rule ID".into()))?;
        if !row["active_version"].is_null() && !row["active_version"].as_i64().is_some_and(|v| approved.contains(&(id, v))) {
            return Err(DbErr::Custom(format!("page rule {id} refers to a missing approved version")));
        }
    }
    Ok(())
}

/// What [`sanitise_restored_row`] decided about one snapshot row.
#[derive(Debug, PartialEq, Eq)]
enum RowSanitisation {
    /// The row is valid; restore it as it stands.
    Keep,
    /// The row was repaired in place (historical state the data plane can
    /// no longer express); restore it and report the rewrite.
    Rewritten(&'static str),
    /// The row violates the write-path validation and must not be restored.
    /// The reason is reported as a warning — never silently dropped.
    Skip(String),
}

/// Validates one restored rule or path-exception row against the same
/// checks the write API applies (P0-9): a restore must not bypass
/// `api/rules.rs` and `api/path_exceptions.rs` validation just because the
/// rows arrive from a snapshot instead of a handler.
///
/// `allow`+`off` rules are repaired to `monitor` — the same normalisation
/// migration 000096 and the restore transaction apply — rather than dropped,
/// because that combination is a known historical state, not garbage. Every
/// other violation skips the row and names it in the plan's warnings.
fn sanitise_restored_row(table: &str, row: &mut Value) -> RowSanitisation {
    match table {
        "waf_settings" => {
            let policy = row.get("auto_ban").cloned().and_then(|value| {
                serde_json::from_value::<pingwaf_proto::WafAutoBan>(value).ok()
            });
            if policy.is_some_and(|policy| policy.is_valid()) {
                RowSanitisation::Keep
            } else {
                let policy = if row.get("auto_ban").is_none_or(Value::is_null) {
                    pingwaf_proto::WafAutoBan::LEGACY
                } else {
                    pingwaf_proto::WafAutoBan::RECOMMENDED
                };
                row["auto_ban"] = json!(policy);
                RowSanitisation::Rewritten(
                    "WAF automatic IP ban policy normalised",
                )
            }
        },
        "rules" => {
            // A snapshot predating targeted exceptions represents an ordinary
            // rule, even when the live row now has an exception target.
            if row.get("skip_rule_id").is_none() {
                row["skip_rule_id"] = Value::Null;
            }
            let name = json_key(row, "name").unwrap_or_default();
            let expression = json_key(row, "expression").unwrap_or_default();
            let rule_action = json_key(row, "action").unwrap_or_default();
            let rule_mode = json_key(row, "mode").unwrap_or_default();
            let severity =
                row.get("severity").and_then(Value::as_i64).unwrap_or(3) as i32;
            if let Some(target) =
                row.get("skip_rule_id").filter(|value| !value.is_null())
            {
                if !target.as_str().is_some_and(|id| !id.is_empty())
                    || row
                        .get("managed_rule_id")
                        .is_some_and(|id| !id.is_null())
                    || rule_action != "log"
                    || rule_mode != "monitor"
                {
                    return RowSanitisation::Skip(
                        "invalid scoped WAF rule exception".into(),
                    );
                }
            }
            match check_rule_fields(
                &name,
                &expression,
                &rule_action,
                &rule_mode,
                severity,
            ) {
                Ok(RuleRowFix::AllowOffMonitor) => {
                    row["mode"] = json!(crate::models::mode::MONITOR);
                    RowSanitisation::Rewritten(
                        "action=allow with mode=off normalised to monitor",
                    )
                },
                Ok(RuleRowFix::Keep) => RowSanitisation::Keep,
                Err(reason) => RowSanitisation::Skip(reason),
            }
        },
        "site_path_exceptions" => {
            let path = json_key(row, "path").unwrap_or_default();
            let match_type = row.get("match_type").and_then(Value::as_str);
            let empty: Vec<String> = Vec::new();
            let skip_layers: Vec<String> = row
                .get("skip_layers")
                .and_then(Value::as_array)
                .map(|layers| {
                    layers
                        .iter()
                        .filter_map(|layer| layer.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or(empty);
            match check_path_exception_fields(&path, match_type, &skip_layers) {
                Ok((path, match_type, layers)) => {
                    row["path"] = json!(path);
                    row["match_type"] = json!(match_type);
                    row["skip_layers"] = json!(layers);
                    RowSanitisation::Keep
                },
                Err(reason) => RowSanitisation::Skip(reason),
            }
        },
        _ => RowSanitisation::Keep,
    }
}

fn compute_change(
    spec: &TableSpec,
    live: &[Value],
    restored: &[Value],
) -> TableChange {
    let key = |row: &Value| {
        if spec.filter == Filter::PageRule {
            return format!("{}/{}", row["rule_id"], row["version"]);
        }
        spec.key
            .and_then(|key| json_key(row, key))
            .unwrap_or_else(|| row.to_string())
    };
    let live_by_key: HashMap<String, &Value> =
        live.iter().map(|row| (key(row), row)).collect();
    let restored_by_key: HashMap<String, &Value> =
        restored.iter().map(|row| (key(row), row)).collect();
    let added = restored_by_key
        .keys()
        .filter(|key| !live_by_key.contains_key(*key))
        .count();
    let removed = live_by_key
        .keys()
        .filter(|key| !restored_by_key.contains_key(*key))
        .count();
    let changed = restored_by_key
        .keys()
        .filter(|key| {
            match (live_by_key.get(*key), restored_by_key.get(*key)) {
                (Some(live), Some(restored)) => live != restored,
                _ => false,
            }
        })
        .count();
    TableChange {
        before: live.len(),
        after: restored.len(),
        added,
        removed,
        changed,
    }
}

/// DR-03: scope requirements a restored row imposes on the agent fleet.
///
/// This is the row-to-requirement half of the same decision the write APIs
/// make through `api/capabilities.rs` — a restore must not smuggle in a scope
/// that write path would have rejected. Returns an empty list for rows that
/// carry no gateable scope (including an empty/absent `path`, which is the
/// historical whole-site scope and works on every agent).
fn row_scope_requirements(table: &str, row: &Value) -> Vec<ScopeRequirement> {
    match table {
        "waf_settings" => row
            .get("auto_ban")
            .map(crate::api::waf_settings::read_auto_ban)
            .map(|policy| {
                crate::api::capabilities::auto_ban_requirements(&policy)
            })
            .unwrap_or_default(),
        "rules"
            if row.get("skip_rule_id").and_then(Value::as_str).is_some()
                && row
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true) =>
        {
            vec![crate::api::capabilities::WAF_RULE_EXCEPTION_REQUIREMENT]
        },
        "site_path_exceptions" => {
            let match_type = json_key(row, "match_type").unwrap_or_default();
            let skip_layers: Vec<String> = row
                .get("skip_layers")
                .and_then(Value::as_array)
                .map(|layers| {
                    layers
                        .iter()
                        .filter_map(|layer| layer.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            path_exception_requirements(&match_type, &skip_layers)
        },
        // Optional scopes attached to access/identity rules. `path` is read
        // as `Option` on purpose: an absent column and an explicit empty
        // string both mean "whole site" and impose no requirement.
        "ip_access_rules" | "geo_rules" | "site_basic_auth" | "site_oidc" => {
            let path = row.get("path").and_then(Value::as_str);
            let match_type = json_key(row, "match_type").unwrap_or_default();
            attached_scope_requirements(path, &match_type)
        },
        _ => Vec::new(),
    }
}

/// The rejection message for a restore blocked by an under-capable agent.
/// Site, agent name, agent version, capability and minimum are all named so
/// the operator can act without opening the database.
fn restore_rejection_message(
    site: &str,
    agent: &str,
    version: &str,
    requirement: &ScopeRequirement,
) -> String {
    format!(
        "restore rejected: site {site} needs agent >= {} for {}, \
         but agent {agent} reports {version}",
        requirement.min, requirement.label
    )
}

/// site_id → human-readable label for rejection messages: the domain when
/// the snapshot carries one, the raw id otherwise (a restore without the
/// `sites` table must still be able to name the site it rejects).
fn site_domains_for(site_rows: &[Value]) -> BTreeMap<Uuid, String> {
    site_rows
        .iter()
        .filter_map(|row| {
            let id = uuid_field(row, "id")?;
            let domain = json_key(row, "domain")
                .filter(|domain| !domain.trim().is_empty())
                .unwrap_or_else(|| id.to_string());
            Some((id, domain))
        })
        .collect()
}

/// DR-03 gate: rejects the whole restore when any restored row needs a
/// capability the current fleet cannot deliver.
///
/// Runs inside the caller's transaction, before [`apply_restore`] deletes or
/// inserts anything, so a rejection leaves the live configuration untouched.
/// Rows are grouped per site and requirement and one
/// [`site_agents_below`] query per `(site, min)` decides; the message cites
/// the first agent reported below the bar, the same wording contract as the
/// write-path gate.
async fn ensure_plan_scopes_supported<C: ConnectionTrait>(
    db: &C,
    tables: &[PreparedTable],
) -> Result<(), RestoreError> {
    // site_id -> (min, label) -> first offending row, for the message.
    let mut needed: BTreeMap<
        Uuid,
        BTreeMap<(&'static str, &'static str), String>,
    > = BTreeMap::new();
    let mut site_rows: Vec<Value> = Vec::new();
    for prepared in tables {
        if prepared.spec.name == "sites" {
            site_rows.extend(prepared.rows.iter().cloned());
        }
        for row in &prepared.rows {
            let requirements = row_scope_requirements(prepared.spec.name, row);
            if requirements.is_empty() {
                continue;
            }
            let Some(site_id) = uuid_field(row, "site_id") else {
                continue;
            };
            let row_id = json_key(row, "id").unwrap_or_default();
            for requirement in requirements {
                needed
                    .entry(site_id)
                    .or_default()
                    .entry((requirement.min, requirement.label))
                    .or_insert_with(|| {
                        format!("{} row {row_id}", prepared.spec.name)
                    });
            }
        }
    }
    // One lookup per (site, minimum); agents are few but visibility is a
    // per-agent query, so the queries are deduplicated first — a large
    // restore costs one query per distinct requirement, not per row.
    let mut lookups: BTreeSet<(Uuid, &'static str)> = BTreeSet::new();
    for (site_id, requirements) in &needed {
        for key in requirements.keys() {
            let (min, _) = *key;
            lookups.insert((*site_id, min));
        }
    }
    let mut below_cache: HashMap<(Uuid, &'static str), Vec<(String, String)>> =
        HashMap::new();
    for (site_id, min) in &lookups {
        let below = site_agents_below(db, *site_id, min)
            .await
            .map_err(|err| RestoreError::Db(DbErr::Custom(err.to_string())))?;
        below_cache.insert((*site_id, *min), below);
    }
    let site_domains = site_domains_for(&site_rows);
    for (site_id, requirements) in &needed {
        let site = site_domains
            .get(site_id)
            .cloned()
            .unwrap_or_else(|| site_id.to_string());
        for ((min, label), example) in requirements {
            let (min, label) = (*min, *label);
            let below = &below_cache[&(*site_id, min)];
            if let Some((agent, version)) = below.first() {
                tracing::warn!(
                    site = %site,
                    table_row = %example,
                    requirement_min = min,
                    requirement_label = label,
                    agent = %agent,
                    agent_version = %version,
                    "restore rejected: restored configuration needs a capability the agent fleet cannot deliver"
                );
                return Err(RestoreError::AgentTooOld(
                    restore_rejection_message(
                        &site,
                        agent,
                        version,
                        &ScopeRequirement { min, label },
                    ),
                ));
            }
        }
    }
    Ok(())
}

async fn check_restore_ingress<C: ConnectionTrait>(
    db: &C,
    plan: &RestorePlan,
    agents: &crate::grpc::AgentRegistry,
) -> Result<(), RestoreError> {
    let sites = plan.tables.iter().find(|table| table.spec.name == "sites");
    if sites.is_none()
        && !plan
            .tables
            .iter()
            .any(|table| table.spec.name == "site_ssl")
    {
        return Ok(());
    }
    let mut claims = Vec::new();
    let mut zip_releases = Vec::new();
    let mut static_content = std::collections::HashSet::<Uuid>::new();
    let mut large_archives = std::collections::HashSet::<Uuid>::new();
    let mut assignments = Vec::new();
    for row in sites.into_iter().flat_map(|table| &table.rows) {
        let fields: crate::api::sites::IngressFields =
            serde::Deserialize::deserialize(row)
                .map_err(|err| DbErr::Custom(err.to_string()))?;
        let handler: Option<crate::models::site_handler::SiteHandler> =
            serde_json::from_value(row["site_handler"].clone())
                .map_err(|e| RestoreError::Ingress(ApiError::BadRequest(e.to_string())))?;
        if let Some(handler) = &handler {
            handler.to_proto().map_err(|e| RestoreError::Ingress(ApiError::BadRequest(e)))?;
            if let crate::models::site_handler::SiteHandler::Zip { digest } = handler {
                zip_releases.push(json!({"id":row["id"], "digest":digest}));
            }
        }
        let (port, protocol) = fields
            .resolve_for_site(None, true, agents.admin_port, handler.is_some())
            .map_err(RestoreError::Ingress)?;
        let extra = fields.additional(None, port, true, agents.admin_port)
            .map_err(RestoreError::Ingress)?;
        agents.validate_site_ports(port, &extra).map_err(RestoreError::Ingress)?;
        if let (Some(port), Some(protocol)) = (port, protocol.as_deref()) {
            let id = uuid_field(row, "id").ok_or_else(|| {
                DbErr::Custom("invalid restored site id".into())
            })?;
            let owner = uuid_field(row, "user_id").ok_or_else(|| {
                DbErr::Custom("invalid restored site owner".into())
            })?;
            if matches!(handler, Some(crate::models::site_handler::SiteHandler::Static { .. } | crate::models::site_handler::SiteHandler::Zip { .. })) {
                static_content.insert(id);
            }
            // Before the tag migration the database has no target_tags column.
            let tags: Vec<String> = row.get("target_tags").cloned()
                .map(serde_json::from_value).transpose()
                .map_err(|err| DbErr::Custom(format!("invalid restored target tags: {err}")))?
                .unwrap_or_default();
            assignments.push((
                id,
                owner,
                port,
                protocol.to_owned(),
                row["status"] == crate::models::site_status::ACTIVE,
                tags.clone(),
            ));
            for entry in extra {
                let (port, protocol) = crate::models::site::parse_listener(&entry)
                    .ok_or_else(|| DbErr::Custom("invalid restored listener".into()))?;
                assignments.push((id, owner, i32::from(port), protocol.to_owned(), row["status"] == crate::models::site_status::ACTIVE, tags.clone()));
                claims.push(json!({"id":id,"domain":row["domain"],"aliases":row["alternate_domains"],
                    "port":port,"protocol":protocol}));
            }
        }
        claims.push(json!({"id":row["id"], "domain":row["domain"], "aliases":row["alternate_domains"],
            "port":port, "protocol":protocol}));
    }
    if !zip_releases.is_empty() {
        if let Some(missing) = db.query_one_raw(statement(db, "
            SELECT z.id FROM jsonb_to_recordset($1) AS z(id uuid,digest text)
            WHERE NOT EXISTS (SELECT FROM static_releases r WHERE r.site_id=z.id AND r.digest=z.digest
                              AND r.digest=encode(sha256(r.archive),'hex'))
              AND NOT EXISTS (SELECT FROM backup_zip_releases b
                              WHERE b.backup_id=$2 AND b.site_id=z.id AND b.digest=z.digest)
            LIMIT 1", vec![json!(zip_releases).into(), plan.source_backup_id.into()])).await? {
            let id: Uuid = missing.try_get("", "id")?;
            return Err(RestoreError::Ingress(ApiError::BadRequest(format!(
                "matching uploaded static release is unavailable for site {id}"
            ))));
        }
        let rows = db.query_all_raw(statement(db, "
            SELECT z.id FROM jsonb_to_recordset($1) AS z(id uuid,digest text)
            WHERE EXISTS (SELECT FROM static_releases r WHERE r.site_id=z.id AND r.digest=z.digest
                           AND octet_length(r.archive)>$3)
               OR EXISTS (SELECT FROM backup_zip_releases b JOIN backup_zip_objects o USING(backup_id,digest)
                           WHERE b.backup_id=$2 AND b.site_id=z.id AND b.digest=z.digest AND octet_length(o.archive)>$3)",
            vec![json!(zip_releases).into(),plan.source_backup_id.into(),(pingwaf_content::MAX_UPLOAD as i32).into()])).await?;
        for row in rows { large_archives.insert(row.try_get("", "id")?); }
    }
    let tls = plan
        .tables
        .iter()
        .find(|table| table.spec.name == "site_ssl");
    let tls_rows: Vec<_> = tls.into_iter().flat_map(|table| &table.rows).map(|row| json!({
        "site_id":row["site_id"], "hsts_enabled":row["hsts_enabled"], "always_use_https":row["always_use_https"]
    })).collect();
    // Compare the post-restore namespace in one read, including live sites outside the snapshot.
    // Generate suffixes so the hostname join need not compare every pair of sites.
    let sql = r#"
        WITH proposed AS (
            SELECT * FROM jsonb_to_recordset($1) AS x(id uuid, domain text, aliases text[], port int, protocol text)
        ), final_sites AS (
            SELECT * FROM proposed
            UNION ALL
            SELECT s.id, s.domain, s.alternate_domains, listener.port, listener.protocol FROM sites s
            CROSS JOIN LATERAL (
                SELECT s.ingress_port AS port, s.ingress_protocol AS protocol
                UNION ALL
                SELECT split_part(value, ':', 2)::integer, split_part(value, ':', 1)
                FROM jsonb_array_elements_text(coalesce(to_jsonb(s)->'additional_ingresses', '[]'::jsonb))
            ) listener
            WHERE NOT EXISTS (SELECT FROM proposed p WHERE p.id = s.id)
              AND NOT EXISTS (SELECT FROM jsonb_array_elements_text($2) removed WHERE removed.value::uuid = s.id)
        ), final_tls AS (
            SELECT * FROM jsonb_to_recordset($3) AS x(site_id uuid, hsts_enabled boolean, always_use_https boolean)
            UNION ALL
            SELECT site_id, hsts_enabled, always_use_https FROM site_ssl
            WHERE NOT $4::boolean OR ($5::uuid IS NOT NULL AND site_id <> $5)
        ), hosts(id, port, host) AS (
            SELECT id, physical_port, unnest(array_prepend(domain, aliases)) COLLATE "C" AS host
            FROM final_sites CROSS JOIN LATERAL unnest(
                CASE WHEN port IS NULL THEN ARRAY[80,443] ELSE ARRAY[port] END
            ) AS listener(physical_port)
        ), labels AS (
            SELECT id, port, host, string_to_array(host,'.') AS parts FROM hosts
        )
        SELECT CASE
            WHEN EXISTS (SELECT FROM final_sites s JOIN final_tls t ON s.id=t.site_id
                         WHERE s.protocol='http' AND t.always_use_https) THEN 'redirect'
            WHEN EXISTS (SELECT FROM final_sites plain JOIN hosts p ON p.id=plain.id
                         CROSS JOIN hosts h JOIN final_tls t ON t.site_id=h.id
                         WHERE plain.protocol='http' AND t.hsts_enabled AND site_ingress_hosts_overlap(p.host,h.host)) THEN 'hsts'
            WHEN EXISTS (SELECT FROM hosts WHERE site_ingress_hostname_valid(host) IS NOT TRUE) THEN 'hostname'
            WHEN EXISTS (SELECT FROM final_sites CROSS JOIN LATERAL unnest(
                CASE WHEN port IS NULL THEN ARRAY[80,443] ELSE ARRAY[port] END
            ) AS listener(physical_port) GROUP BY physical_port HAVING count(DISTINCT
                coalesce(protocol, CASE physical_port WHEN 80 THEN 'http' ELSE 'https' END)) > 1) THEN 'protocol'
            WHEN EXISTS (SELECT FROM hosts GROUP BY port,host HAVING count(*) > 1) THEN 'domain'
            WHEN EXISTS (SELECT FROM labels l CROSS JOIN LATERAL generate_series(2,cardinality(parts)) pos
                         JOIN hosts w ON true WHERE w.port = l.port AND w.id <> l.id
                           AND w.host = ('*.' || array_to_string(l.parts[pos:cardinality(l.parts)],'.')) COLLATE "C") THEN 'domain'
        END AS conflict"#;
    let result = db
        .query_one_raw(statement(
            db,
            sql,
            vec![
                Value::Array(claims).into(),
                json!(plan.prune_site_ids).into(),
                Value::Array(tls_rows).into(),
                tls.is_some().into(),
                plan.scope.column_value().into(),
            ],
        ))
        .await?
        .ok_or_else(|| {
            DbErr::Custom("missing restore ingress validation result".into())
        })?;
    let conflict: Option<String> = result.try_get_by_index(0)?;
    if let Some(kind) = conflict {
        let (message, code) = match kind.as_str() {
            "hsts" => (
                "restored HSTS overlaps a custom HTTP ingress hostname",
                "site.ingress_invalid",
            ),
            "redirect" => (
                "restored custom HTTP ingress cannot redirect to HTTPS",
                "site.ingress_invalid",
            ),
            "domain" => (
                "restored hostname or alias is already served on this ingress",
                "site.domain_conflict",
            ),
            "protocol" => (
                "restored sites use different protocols on one port",
                crate::api::sites::INGRESS_PROTOCOL_CONFLICT,
            ),
            _ => ("invalid restored hostname or alias", "site.ingress_invalid"),
        };
        return Err(RestoreError::Ingress(
            ApiError::BadRequest(message.into()).with_code(code),
        ));
    }
    if !assignments.is_empty()
        && !crate::api::sites::custom_ingress_writes_enabled(db).await?
    {
        return Err(RestoreError::Ingress(ApiError::BadRequest(
            "custom ingress writes are disabled by the installed database migration".into()
        ).with_code("site.ingress_unavailable")));
    }
    for (id, owner, port, protocol, active, tags) in assignments {
        crate::grpc::check_assigned_ingress(
            db, agents, id, owner, port, &protocol, active, static_content.contains(&id), large_archives.contains(&id), &tags,
        )
        .await
        .map_err(RestoreError::Ingress)?;
    }
    Ok(())
}

/// Plans a restore and gates it on agent capabilities before anything is
/// written. See [`ensure_plan_scopes_supported`] for the DR-03 rejection.
pub async fn prepare_restore<C: ConnectionTrait>(
    db: &C,
    scope: VersionScope,
    snapshot: &Value,
    options: RestoreOptions,
) -> Result<RestorePlan, RestoreError> {
    prepare_restore_with_agents(
        db,
        &crate::grpc::AgentRegistry::new(),
        scope,
        snapshot,
        options,
    )
    .await
}

/// Online callers supply the registry that owns their authenticated streams.
pub async fn prepare_restore_with_agents<C: ConnectionTrait>(
    db: &C,
    agents: &crate::grpc::AgentRegistry,
    scope: VersionScope,
    snapshot: &Value,
    options: RestoreOptions,
) -> Result<RestorePlan, RestoreError> {
    let (schema, mut tables) = normalise_tables(snapshot, scope)?;
    if schema >= 8 {
        if let Some(rows) = tables.get_mut("instance_settings").and_then(Value::as_array_mut) {
            normalize_proxy_body_limit(rows).map_err(RestoreError::Ingress)?;
        }
    }
    let mut plan = prepare_restore_inner(db, scope, schema, tables, options).await?;
    check_pruned_zip_releases(db, &mut plan).await?;
    certificates::validate(db, &plan).await?;
    check_restore_ingress(db, &plan, agents).await?;
    ensure_plan_scopes_supported(db, &plan.tables).await?;
    Ok(plan)
}

// The stored value is JSON inside a text column. Normalize before comparing
// rows and hashing the preview so the confirmed plan writes exactly that value.
fn normalize_proxy_body_limit(rows: &mut [Value]) -> Result<(), ApiError> {
    use crate::api::proxy_settings::{normalize_size, ProxySettings, SETTINGS_KEY};

    let mut limits = rows.iter_mut().filter(|row| row["key"] == SETTINGS_KEY);
    let Some(row) = limits.next() else { return Ok(()) };
    if limits.next().is_some() {
        return Err(ApiError::BadRequest(format!("duplicate {SETTINGS_KEY}")));
    }
    let mut setting: ProxySettings = row["value"]
        .as_str()
        .filter(|raw| raw.trim_start().starts_with('{'))
        .and_then(|raw| serde_json::from_str(raw).ok())
        .ok_or_else(|| ApiError::BadRequest(format!("invalid {SETTINGS_KEY} configuration")))?;
    setting.client_max_body_size = normalize_size(&setting.client_max_body_size)?;
    row["value"] = Value::String(serde_json::to_string(&setting).map_err(ApiError::internal)?);
    Ok(())
}

/// Verify every release that deletion would cascade, including earlier
/// versions that the operator can still select on the site's releases page.
async fn check_pruned_zip_releases<C: ConnectionTrait>(
    db: &C,
    plan: &mut RestorePlan,
) -> Result<(), RestoreError> {
    if plan.prune_site_ids.is_empty() {
        return Ok(());
    }
    let rows = db.query_all_raw(statement(db, "
        SELECT s.id, COALESCE(s.site_handler->>'kind'='zip',false)
          AND NOT EXISTS (SELECT FROM static_releases a WHERE a.site_id=s.id
                          AND a.digest=s.site_handler->>'digest') AS missing,
          COALESCE(bool_and(r.digest=encode(sha256(r.archive),'hex')),true) AS valid,
          COALESCE(jsonb_agg(jsonb_build_array(r.digest,r.published_at) ORDER BY r.digest)
                   FILTER (WHERE r.digest IS NOT NULL),'[]') AS versions
        FROM sites s LEFT JOIN static_releases r ON r.site_id=s.id
        WHERE s.id=ANY($1::uuid[]) GROUP BY s.id ORDER BY s.id",
        vec![plan.prune_site_ids.clone().into()])).await?;
    let mut hash = Sha256::new();
    hash.update(plan.state_digest.as_bytes());
    for row in rows {
        let id: Uuid = row.try_get("", "id")?;
        if row.try_get::<bool>("", "missing")? || !row.try_get::<bool>("", "valid")? {
            return Err(RestoreError::Ingress(ApiError::Conflict(format!(
                "Cannot remove site {id}: a ZIP release is missing or its checksum does not match"
            ))));
        }
        let versions: Value = row.try_get("", "versions")?;
        let count = versions.as_array().map_or(0, Vec::len);
        if count > 0 {
            hash.update(id.as_bytes());
            hash.update(versions.to_string().as_bytes());
            plan.warnings.push(format!(
                "Removing site {id} retains {count} ZIP release(s) locally with the pre-restore backup."
            ));
        }
    }
    plan.state_digest = hex::encode(hash.finalize());
    Ok(())
}

async fn prepare_restore_inner<C: ConnectionTrait>(
    db: &C,
    scope: VersionScope,
    schema: i64,
    tables: BTreeMap<String, Value>,
    options: RestoreOptions,
) -> Result<RestorePlan, DbErr> {
    if schema >= 6 && scope != VersionScope::Global
        && (!tables.contains_key("page_integrity_rules") || !tables.contains_key("page_integrity_versions"))
    {
        return Err(DbErr::Custom("snapshot is missing page integrity rules or approved versions".into()));
    }
    if scope == VersionScope::Deployment && schema >= 2 {
        let missing: Vec<_> = tables_for_schema(scope, schema)
            .into_iter()
            .filter(|spec| match spec.name {
                "node_listener_policies" | "node_listener_overrides" => schema >= 3,
                "tunnel_settings" | "tunnel_connectors" => schema >= 4,
                _ => true,
            })
            .filter(|spec| !tables.contains_key(spec.name))
            .map(|spec| spec.name)
            .collect();
        if !missing.is_empty() {
            return Err(DbErr::Custom(format!(
                "deployment snapshot is incomplete; missing tables: {}",
                missing.join(", ")
            )));
        }
    }
    let site_id = scope.column_value();
    let snapshot_site_ids = rows_for(schema, &tables, "sites")?
        .unwrap_or_default()
        .iter()
        .filter_map(|row| json_key(row, "id"))
        .collect::<BTreeSet<_>>();
    let sites_spec = spec_for("sites")
        .ok_or_else(|| DbErr::Custom("sites is not catalogued".into()))?;
    let live_sites = if scope == VersionScope::Deployment {
        query_rows(db, sites_spec, None).await?
    } else {
        Vec::new()
    };
    let retained_site_ids: BTreeSet<Uuid> = if options.prune_sites {
        BTreeSet::new()
    } else {
        live_sites
            .iter()
            .filter_map(|row| uuid_field(row, "id"))
            .filter(|id| !snapshot_site_ids.contains(&id.to_string()))
            .collect()
    };
    let mut prepared = Vec::new();
    let mut changed_owned_certificates = Vec::new();
    let mut state_digest = Sha256::new();
    let mut owner_changes = Vec::new();
    let mut columns = HashMap::new();
    let mut warnings = Vec::new();
    let mut skipped_rows = 0usize;
    let mut retained_page_rules = BTreeSet::new();
    if schema < 6 && scope != VersionScope::Global {
        warnings.push("This snapshot predates page integrity backups. Existing sites keep their page rules. Recreated sites have no saved page baselines in this snapshot.".into());
    }
    if scope == VersionScope::Deployment && schema == 2 {
        warnings.push("This snapshot predates panel-managed listeners. Existing node address policies are retained.".into());
    }

    for spec in tables_for_schema(scope, schema) {
        let Some(rows) = rows_for(schema, &tables, spec.name)? else {
            continue;
        };
        let valid_columns = match columns.get(spec.name) {
            Some(columns) => columns,
            None => {
                let loaded = columns_for(db, spec.name).await?;
                columns.insert(spec.name, loaded);
                columns.get(spec.name).ok_or_else(|| {
                    DbErr::Custom("column cache was not populated".into())
                })?
            },
        };
        for row in &rows {
            let object = row.as_object().ok_or_else(|| {
                DbErr::Custom(format!(
                    "{} contains a non-object row",
                    spec.name
                ))
            })?;
            if let Some(unknown) = object
                .keys()
                .find(|field| !valid_columns.contains_key(*field))
            {
                return Err(DbErr::Custom(format!(
                    "{spec_name} contains unknown column {unknown}",
                    spec_name = spec.name
                )));
            }
            if matches!(spec.name, "site_ssl" | "site_upstream_pools")
                && object.keys().any(|field| field.starts_with("last_"))
            {
                return Err(DbErr::Custom(format!("{} cannot restore TLS observations", spec.name)));
            }
            if spec.name == "page_integrity_rules" && object.keys().any(|k| k.starts_with("candidate_") || k == "dynamic_review") {
                return Err(DbErr::Custom("page integrity snapshots cannot supply observations or pending reviews".into()));
            }
            if let Some(id) = site_id {
                match spec.filter {
                    Filter::SiteRoot => {
                        if uuid_field(row, "id") != Some(id) {
                            return Err(DbErr::Custom(
                                "snapshot site root does not match its scope"
                                    .into(),
                            ));
                        }
                    },
                    Filter::SiteId
                        if uuid_field(row, "site_id") != Some(id) =>
                    {
                        return Err(DbErr::Custom(format!(
                            "{} contains a row from another site",
                            spec.name
                        )));
                    },
                    _ => {},
                }
            }
            if let Filter::InstanceKeys(keys) = spec.filter {
                let key =
                    row.get("key").and_then(Value::as_str).unwrap_or_default();
                if !keys.contains(&key) {
                    return Err(DbErr::Custom(format!(
                        "instance_settings key {key} is not restorable configuration"
                    )));
                }
            }
        }

        let mut live_rows = query_rows(db, spec, site_id).await?;
        // Snapshot capture omits the empty listener list for compatibility.
        // Compare the effective configuration on both sides of a restore.
        if spec.filter == Filter::SiteRoot && valid_columns.contains_key("additional_ingresses") {
            for row in &mut live_rows {
                if row.get("additional_ingresses").is_none() {
                    row["additional_ingresses"] = json!([]);
                }
            }
        }
        let live: HashMap<String, Value> = spec
            .key
            .map(|key| {
                live_rows
                    .iter()
                    .filter_map(|row| {
                        json_key(row, key).map(|id| (id, row.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut merged = Vec::with_capacity(rows.len());
        for mut row in rows {
            // Rule and path-exception rows must satisfy the same validation
            // the write API enforces: a restore cannot smuggle in what
            // `api/rules.rs` / `api/path_exceptions.rs` would reject. Invalid
            // rows are skipped and reported, not silently dropped; the
            // historical `allow`+`off` rule state is repaired instead.
            let row_id = json_key(&row, "id").unwrap_or_default();
            if spec.name == "error_pages" {
                let scope = row["scope"].as_str().unwrap_or("site");
                let status = row["status_code"].as_i64().and_then(|v| i32::try_from(v).ok())
                    .ok_or_else(|| DbErr::Custom(format!("error page {row_id}: invalid status code")))?;
                crate::api::error_pages::validate_definition(scope, status,
                    row["content_type"].as_str().unwrap_or("text/html"), row["body_template"].as_str().unwrap_or(""))
                    .map_err(|e| DbErr::Custom(format!("error page {row_id}: {e}")))?;
            }
            match sanitise_restored_row(spec.name, &mut row) {
                RowSanitisation::Keep => {},
                RowSanitisation::Rewritten(what) => warnings.push(format!(
                    "{spec_name} row {row_id}: {what}",
                    spec_name = spec.name
                )),
                RowSanitisation::Skip(reason) => {
                    // Dropping a blocking/challenge rule tightens the site;
                    // dropping an invalid one is different: the restore first
                    // deletes the site's whole rule set, so silently skipping
                    // it would erase a real security rule. Fail the whole
                    // restore instead of reporting success with less cover.
                    if spec.name == "rules"
                        && matches!(
                            json_key(&row, "action").as_deref(),
                            Some("block" | "challenge" | "js_challenge")
                        )
                    {
                        return Err(DbErr::Custom(format!(
                            "{} row {row_id} is an enforcing rule that cannot be restored ({reason}); restore aborted",
                            spec.name
                        )));
                    }
                    warnings.push(format!(
                        "{spec_name} row {row_id}: invalid ({reason}); skipped",
                        spec_name = spec.name
                    ));
                    // DR32-07: a skipped row means the restored state is not
                    // what the snapshot actually ran. The drop itself stays
                    // (aborting would make older snapshots unrestorable), but
                    // it must be visible: one warn per row here, a counted
                    // summary on the report and the completion log.
                    tracing::warn!(
                        table = spec.name,
                        row_id = %row_id,
                        reason = %reason,
                        "restored row skipped: it fails the current validation"
                    );
                    skipped_rows += 1;
                    continue;
                },
            }
            let restored = merge_row(
                db,
                spec,
                schema,
                row,
                &live,
                &options,
                valid_columns,
            )
            .await?;
            if spec.name == "site_certificates" && site_id.is_some() && live.get(&row_id) != Some(&restored) {
                if let Some(id) = uuid_field(&restored, "id") {
                    changed_owned_certificates.push(id);
                }
            }
            if spec.name == "sites" {
                let before = spec
                    .key
                    .and_then(|key| json_key(&restored, key))
                    .and_then(|key| live.get(&key))
                    .and_then(|row| uuid_field(row, "user_id"));
                let after = uuid_field(&restored, "user_id");
                if before != after {
                    owner_changes.push(json!({
                        "site_id": restored["id"].clone(),
                        "from": before,
                        "to": after,
                    }));
                }
            }
            merged.push(restored);
        }
        if spec.name == "page_integrity_rules" {
            retained_page_rules.extend(live_rows.iter().filter(|row| uuid_field(row, "site_id")
                .is_some_and(|id| retained_site_ids.contains(&id))).filter_map(|row| uuid_field(row, "id")));
        }
        if matches!(spec.filter, Filter::SiteId | Filter::PageRule) && !retained_site_ids.is_empty() {
            // A site retained outside an ordinary rollback keeps its complete
            // configuration too, not merely its `sites` root row. These live
            // rows are therefore retained in the replacement plan as well.
            merged.extend(
                live_rows
                    .iter()
                    .filter(|row| {
                        if spec.filter == Filter::PageRule {
                            uuid_field(row, "rule_id").is_some_and(|id| retained_page_rules.contains(&id))
                        } else {
                            uuid_field(row, "site_id").is_some_and(|id| retained_site_ids.contains(&id))
                        }
                    })
                    .cloned(),
            );
        }
        let change = compute_change(spec, &live_rows, &merged);
        state_digest.update(spec.name.as_bytes());
        hash_restore_rows(&mut state_digest, spec.name, &live_rows, &[]);
        // The immutable backup and live rows bind secret values. Newly sealed
        // target credentials get a fresh nonce each time a backup is decrypted.
        hash_restore_rows(&mut state_digest, spec.name, &merged, spec.secrets);
        prepared.push(PreparedTable {
            spec,
            rows: merged,
            change,
        });
    }

    validate_references(db, &prepared).await?;

    let mut prune_site_ids = Vec::new();
    if scope == VersionScope::Deployment {
        for row in live_sites {
            if !snapshot_site_ids
                .contains(&json_key(&row, "id").unwrap_or_default())
            {
                if let Some(id) = uuid_field(&row, "id") {
                    if options.prune_sites {
                        prune_site_ids.push(id);
                    } else {
                        warnings.push(format!(
                            "site {id} is absent from the snapshot and was retained"
                        ));
                    }
                }
            }
        }
    }
    if schema < 6 && !prune_site_ids.is_empty() {
        let spec = spec_for("page_integrity_rules").expect("catalogued page rules");
        for id in &prune_site_ids {
            let rules = query_rows(db, spec, Some(*id)).await?;
            if !rules.is_empty() {
                warnings.push(format!("Deleting site {id} removes {} page integrity rules. They are included in the new pre-restore backup.", rules.len()));
                hash_restore_rows(&mut state_digest, spec.name, &rules, &[]);
            }
        }
    }

    Ok(RestorePlan {
        scope,
        source_backup_id: options.source_backup_id,
        state_digest: hex::encode(state_digest.finalize()),
        tables: prepared,
        changed_owned_certificates,
        prune_site_ids,
        owner_changes,
        warnings,
        skipped_rows,
    })
}

// Compound-key tables can have ties in their catalogue ordering. Bind row
// contents independently of query order, while retaining duplicate counts.
fn hash_restore_rows(hash: &mut Sha256, table: &str, rows: &[Value], omit: &[&str]) {
    // Restoring keeps these operational fields live. A routine health probe
    // or unchanged subscription refresh must not invalidate a user's review.
    let runtime_fields: &[&str] = match table {
        "ip_groups" => &["last_synced_at", "last_sync_error"],
        "site_upstreams" => &["health_status"],
        _ => &[],
    };
    let mut digests = Vec::with_capacity(rows.len());
    for row in rows {
        let mut row = row.clone();
        if let Some(fields) = row.as_object_mut() {
            for key in ["created_at", "updated_at"].into_iter()
                .chain(runtime_fields.iter().copied()).chain(omit.iter().copied()) {
                fields.remove(key);
            }
        }
        row.sort_all_objects();
        digests.push(Sha256::digest(row.to_string().as_bytes()));
    }
    digests.sort_unstable();
    hash.update((digests.len() as u64).to_be_bytes());
    for digest in digests {
        hash.update(digest);
    }
}

async fn delete_rows(
    txn: &DatabaseTransaction,
    prepared: &PreparedTable,
    site_id: Option<Uuid>,
    pruned_sites: &[Uuid],
) -> Result<(), DbErr> {
    let spec = prepared.spec;
    if matches!(spec.name, "sites" | "node_listener_policies") {
        return Ok(());
    }
    if spec.filter == Filter::Singleton && !prepared.rows.is_empty() {
        // Singleton rows are upserted below; deleting them would lose their
        // identity and any live fields a v1 snapshot needs.
        if spec.name != "api_protection_settings" {
            return Ok(());
        }
    }
    let table = quote_ident(spec.name);
    let mut values = Vec::new();
    let scope_sql = match (spec.filter, site_id) {
        (Filter::SiteId, Some(id)) => {
            values.push(id.into());
            " WHERE site_id = $1"
        },
        (Filter::PageRule, Some(id)) => {
            values.push(id.into());
            " WHERE rule_id IN (SELECT id FROM page_integrity_rules WHERE site_id = $1)"
        },
        (Filter::Singleton, _) => " WHERE id = 1",
        (Filter::InstanceKeys(keys), _) => {
            values.push(keys.iter().map(|key| key.to_string()).collect::<Vec<_>>().into());
            " WHERE key = ANY($1::text[])"
        },
        _ => "",
    };
    if spec.name == "page_integrity_rules" {
        // Keep the row and its observations/events when restoring the same
        // rule. Only removed rules should cascade to their runtime data.
        let ids: Vec<Uuid> = prepared.rows.iter().filter_map(|r| uuid_field(r, "id")).collect();
        let conjunction = if scope_sql.is_empty() { " WHERE " } else { " AND " };
        values.push(ids.into());
        let sql = format!("DELETE FROM {table}{scope_sql}{conjunction}NOT (id = ANY(${}::uuid[]))", values.len());
        txn.execute_raw(statement(txn, sql, values)).await?;
        return Ok(());
    }
    if spec.name == "site_certificates" {
        return certificates::delete_omitted(txn, site_id, &prepared.rows, pruned_sites).await;
    }
    txn.execute_raw(statement(
        txn,
        format!("DELETE FROM {table}{scope_sql}"),
        values,
    ))
    .await?;
    Ok(())
}

async fn insert_rows(
    txn: &DatabaseTransaction,
    spec: &TableSpec,
    rows: &[Value],
) -> Result<(), DbErr> {
    if rows.is_empty() {
        return Ok(());
    }
    let table = quote_ident(spec.name);
    txn.execute_raw(statement(
        txn,
        format!(
            "INSERT INTO {table} SELECT * FROM \
             jsonb_populate_recordset(NULL::{table}, $1::jsonb)"
        ),
        vec![Value::Array(rows.to_vec()).into()],
    ))
    .await?;
    Ok(())
}

async fn upsert_rows(
    txn: &DatabaseTransaction,
    spec: &TableSpec,
    rows: &[Value],
    site_id: Option<Uuid>,
) -> Result<(), DbErr> {
    if rows.is_empty() {
        return Ok(());
    }
    let key = spec.key.ok_or_else(|| {
        DbErr::Custom(format!("{} has no upsert key", spec.name))
    })?;
    let columns = columns_for(txn, spec.name).await?;
    let table = quote_ident(spec.name);
    let conflict = quote_ident(key);
    let assignments = columns
        .keys()
        .filter(|column| *column != key && (spec.name != "page_integrity_rules"
            || (!column.starts_with("candidate_") && column.as_str() != "dynamic_review")))
        .map(|column| {
            let quoted = quote_ident(column);
            if spec.name == "node_listener_policies" && column == "revision" {
                format!("{quoted} = {table}.{quoted} + 1")
            } else {
                format!("{quoted} = EXCLUDED.{quoted}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let mut sql = format!(
        "INSERT INTO {table} SELECT * FROM \
         jsonb_populate_recordset(NULL::{table}, $1::jsonb) \
         ON CONFLICT ({conflict}) DO UPDATE SET {assignments}"
    );
    if spec.name == "page_integrity_rules" {
        sql.push_str(" WHERE page_integrity_rules.site_id = EXCLUDED.site_id");
    }
    let mut values = vec![Value::Array(rows.to_vec()).into()];
    if let Some(id) = site_id.filter(|_| spec.name == "site_certificates") {
        sql.push_str(" WHERE site_certificates.site_id=$2");
        values.push(id.into());
    }
    let result = txn.execute_raw(statement(txn, sql, values)).await?;
    if result.rows_affected() != rows.len() as u64 {
        return Err(DbErr::Custom(format!("could not restore all rows in {table} within the selected scope")));
    }
    Ok(())
}

pub async fn apply_restore(
    txn: &DatabaseTransaction,
    plan: RestorePlan,
) -> Result<RestoreReport, DbErr> {
    let site_id = plan.scope.column_value();
    let mut shared_certificate_sites = Vec::new();
    if !plan.changed_owned_certificates.is_empty() {
        // Linked sites can serve the owner's certificate explicitly or through
        // automatic selection. Advance their revision in the restore transaction.
        let rows = txn.query_all_raw(statement(txn, "UPDATE sites SET updated_at=now()
            WHERE id <> $1 AND id IN (SELECT site_id FROM site_certificate_links
                WHERE certificate_id=ANY($2::uuid[])) RETURNING id",
            vec![site_id.into(), plan.changed_owned_certificates.into()])).await?;
        for row in rows {
            shared_certificate_sites.push(row.try_get("", "id")?);
        }
    }
    let policy_nodes: Vec<Uuid> = plan.tables.iter()
        .filter(|t| t.spec.name == "node_listener_policies")
        .flat_map(|t| &t.rows).filter_map(|r| uuid_field(r, "id")).collect();
    let mut by_layer = plan.tables.iter().collect::<Vec<_>>();
    by_layer.sort_by_key(|prepared| std::cmp::Reverse(prepared.spec.layer));
    for prepared in by_layer {
        if prepared.spec.name == "node_listener_overrides" {
            if prepared.rows.iter().any(|r| uuid_field(r,"agent_id").is_none_or(|id| !policy_nodes.contains(&id))) {
                return Err(DbErr::Custom("listener override has no node policy in the backup".into()));
            }
            txn.execute_raw(statement(txn,
                "DELETE FROM node_listener_overrides WHERE agent_id = ANY($1::uuid[])",
                vec![policy_nodes.clone().into()])).await?;
        } else {
            delete_rows(txn, prepared, site_id, &plan.prune_site_ids).await?;
        }
    }
    for id in &plan.prune_site_ids {
        txn.execute_raw(statement(
            txn,
            "DELETE FROM sites WHERE id = $1",
            vec![(*id).into()],
        ))
        .await?;
    }

    let mut report = RestoreReport {
        rows_by_table: BTreeMap::new(),
        shared_certificate_sites,
        warnings: plan.warnings.clone(),
        skipped_rows: plan.skipped_rows,
    };
    let mut by_layer = plan.tables.iter().collect::<Vec<_>>();
    by_layer.sort_by_key(|prepared| prepared.spec.layer);
    for prepared in by_layer {
        let singleton = prepared.spec.filter == Filter::Singleton;
        let upsert = prepared.spec.name == "sites"
            || prepared.spec.name == "site_certificates"
            || prepared.spec.name == "page_integrity_rules"
            || prepared.spec.name == "instance_settings"
            || prepared.spec.name == "node_listener_policies"
            || (singleton && !prepared.rows.is_empty());
        if upsert {
            upsert_rows(txn, prepared.spec, &prepared.rows, site_id).await?;
        } else {
            insert_rows(txn, prepared.spec, &prepared.rows).await?;
        }
        report
            .rows_by_table
            .insert(prepared.spec.name.to_string(), prepared.rows.len());
    }
    if let Some(backup_id) = plan.source_backup_id {
        txn.execute_raw(statement(txn, "
            INSERT INTO static_releases(site_id,digest,published_at,archive)
            SELECT r.site_id,r.digest,r.published_at,o.archive FROM backup_zip_releases r
            JOIN backup_zip_objects o USING (backup_id,digest)
            JOIN sites s ON s.id=r.site_id WHERE r.backup_id=$1
            ON CONFLICT (site_id,digest) DO UPDATE
            SET archive=EXCLUDED.archive
            WHERE static_releases.archive IS DISTINCT FROM EXCLUDED.archive", vec![backup_id.into()])).await?;
    }
    for id in policy_nodes {
        let mut policy = crate::listener_policy::read(txn, id).await?;
        if policy.addresses.is_some() || !policy.overrides.is_empty() {
            let original = policy.addresses.clone();
            let overrides: Vec<_> = policy.overrides.iter().map(|o| o.addresses.clone()).collect();
            policy.normalize().map_err(DbErr::Custom)?;
            if policy.addresses != original || policy.overrides.iter().map(|o| &o.addresses).ne(&overrides) {
                return Err(DbErr::Custom("backup contains noncanonical listener addresses".into()));
            }
        }
    }
    // A backup taken before the allow+off fix can restore a whitelist that
    // the engine would drop. Normalise it here as well as in migration 000096
    // and in the data plane, so a restore cannot reintroduce the regression.
    txn.execute_unprepared(
        "UPDATE rules SET mode = 'monitor' \
         WHERE action = 'allow' AND mode = 'off'",
    )
    .await?;
    crate::models::site_handler::check_redirects(txn).await?;
    if txn.query_one_raw(Statement::from_string(txn.get_database_backend(),
        "SELECT 1 FROM sites s WHERE s.site_handler->>'kind'='zip' AND NOT EXISTS
            (SELECT FROM static_releases r WHERE r.site_id=s.id AND r.digest=s.site_handler->>'digest') LIMIT 1"
    )).await?.is_some() {
        return Err(DbErr::Custom("uploaded static site has no matching release in backup".into()));
    }
    txn.execute_unprepared("
        INSERT INTO static_directory_versions(site_id,directory_id,digest)
        SELECT id,site_handler->>'directory_id',site_handler->>'digest'
        FROM sites WHERE site_handler->>'kind'='static' ON CONFLICT DO NOTHING
    ").await?;
    // The caller's transaction is still subject to deferred constraints.
    let restored: usize = report.rows_by_table.values().sum();
    tracing::info!(
        restored,
        skipped = report.skipped_rows,
        tables = report.rows_by_table.len(),
        "restore changes staged for commit"
    );
    Ok(report)
}

pub fn preview(plan: &RestorePlan) -> Value {
    json!({
        "scope": plan.scope.as_str(),
        "tables": plan.tables.iter().map(|prepared| {
            json!({
                "table": prepared.spec.name,
                "before": prepared.change.before,
                "after": prepared.change.after,
                "added": prepared.change.added,
                "removed": prepared.change.removed,
                "changed": prepared.change.changed,
            })
        }).collect::<Vec<_>>(),
        "sites_to_remove": plan.prune_site_ids,
        "owner_changes": plan.owner_changes,
        "warnings": plan.warnings,
        "skipped_rows": plan.skipped_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restored_proxy_body_limit_matches_the_settings_writer() {
        use crate::api::proxy_settings::SETTINGS_KEY;

        let header = json!({"key": "response.server_header", "value": "untouched"});
        let mut rows = vec![header.clone()];
        normalize_proxy_body_limit(&mut rows).unwrap();
        assert_eq!(rows, vec![header.clone()]);
        for (raw, expected) in [(" 8MB ", "8MB"), ("0MB", "0"), ("1GiB", "1GiB")] {
            let value = json!({"client_max_body_size": raw}).to_string();
            let mut rows = [header.clone(), json!({"key": SETTINGS_KEY, "value": value})];
            normalize_proxy_body_limit(&mut rows).unwrap();
            assert_eq!(rows[0], header);
            assert_eq!(rows[1]["value"], json!({"client_max_body_size": expected}).to_string());
            assert!(normalize_proxy_body_limit(&mut [rows[1].clone(), rows[1].clone()]).is_err());
        }
    }

    #[tokio::test]
    async fn invalid_proxy_body_limits_reject_preview_before_database_access() {
        use crate::api::proxy_settings::SETTINGS_KEY;

        let db = sea_orm::DatabaseConnection::default();
        for scope in [VersionScope::Global, VersionScope::Deployment] {
            for value in [
                json!(null), json!("not-json"), json!("{}"), json!(r#"["8MB"]"#),
                json!(r#"{"client_max_body_size":0}"#),
                json!(r#"{"client_max_body_size":"large"}"#),
                json!(r#"{"client_max_body_size":"2TB"}"#),
            ] {
                let snapshot = json!({"schema": 8, "tables": {
                    "instance_settings": [{"key": SETTINGS_KEY, "value": value}]
                }});
                let error = prepare_restore(&db, scope, &snapshot, Default::default())
                    .await.unwrap_err();
                assert!(matches!(ApiError::from(error), ApiError::BadRequest(message)
                    if message.contains("client_max_body_size")));
            }
        }
    }

    #[test]
    fn confirmation_tracks_subscription_contents_across_background_refreshes() {
        let fingerprint = |row| {
            let mut hash = Sha256::new();
            hash_restore_rows(&mut hash, "ip_groups", &[row], &[]);
            hash.finalize()
        };
        let mut group = json!({"id":"a", "ip_ranges":["192.0.2.1"], "last_synced_at":"first", "updated_at":"first"});
        let before = fingerprint(group.clone());
        group["last_synced_at"] = json!("second");
        group["updated_at"] = json!("second");
        assert_eq!(before, fingerprint(group.clone()));
        group["ip_ranges"] = json!(["192.0.2.2"]);
        assert_ne!(before, fingerprint(group));
    }

    #[test]
    fn required_secrets_fail_closed_for_new_rows() {
        assert!(required_secret("site_oidc", "cookie_secret", &json!({})));
        assert!(required_secret(
            "site_visitors",
            "password_hash",
            &json!({})
        ));
        assert!(required_secret(
            "oidc_providers",
            "client_secret",
            &json!({})
        ));
        assert!(required_secret(
            "site_ssl",
            "key_pem",
            &json!({"cert_pem": "cert"})
        ));
        assert!(!required_secret("site_ssl", "key_pem", &json!({})));
        assert!(!required_secret("site_ssl", "key_pem", &json!({"cert_pem": null})));
    }

    #[tokio::test]
    async fn restore_ssl_keys_and_optional_dns_independently() {
        async fn restore(row: Value, existing: Option<&Value>) -> Result<Value, DbErr> {
            let live = existing
                .map(|value| HashMap::from([("ssl".into(), value.clone())]))
                .unwrap_or_default();
            merge_row(
                &sea_orm::DatabaseConnection::default(),
                spec_for("site_ssl").unwrap(),
                1,
                row,
                &live,
                &RestoreOptions::default(),
                &BTreeMap::new(),
            )
            .await
        }

        let live = json!({"id":"ssl", "cert_pem":"old", "key_pem":"old-key",
                          "acme_dns_config":{"provider":"old"}});
        for dns in [Value::Null, json!({"provider":"new"})] {
            let full = json!({"id":"ssl", "cert_pem":"new", "key_pem":"new-key",
                              "acme_dns_config":dns});
            assert_eq!(restore(full.clone(), None).await.unwrap(), full);
            assert_eq!(restore(full.clone(), Some(&live)).await.unwrap(), full);
        }

        let redacted = json!({"id":"ssl", "cert_pem":"old"});
        assert_eq!(restore(redacted.clone(), Some(&live)).await.unwrap(), live);
        let other = json!({"id":"ssl", "cert_pem":"different"});
        let no_key = json!({"id":"ssl", "cert_pem":"old", "key_pem":null});
        for (row, existing) in [(redacted.clone(), None), (redacted, Some(&no_key)), (other, Some(&live))] {
            let error = ApiError::from(RestoreError::from(restore(row, existing).await.unwrap_err()));
            assert!(matches!(error, ApiError::Conflict(message) if message == MATCHING_CERTIFICATE_KEY_REQUIRED));
        }
        let unknown = ApiError::from(RestoreError::from(DbErr::Custom("unrelated storage detail".into())));
        assert!(matches!(unknown, ApiError::Internal(_)));
        let cleared = json!({"id":"ssl", "cert_pem":null});
        for existing in [None, Some(&live)] {
            let restored = restore(cleared.clone(), existing).await.unwrap();
            assert_eq!(restored.get("key_pem"), Some(&Value::Null));
        }
    }

    #[test]
    fn uuid_keys_are_raw_strings_not_json_quoted() {
        let id = Uuid::new_v4();
        assert_eq!(json_key(&json!({"id": id}), "id"), Some(id.to_string()));
    }

    #[test]
    fn prepared_reference_ids_use_raw_uuid_strings() {
        let id = Uuid::new_v4();
        let spec = spec_for("ip_groups").expect("catalogued");
        let prepared = [PreparedTable {
            spec,
            rows: vec![json!({"id": id})],
            change: TableChange {
                before: 0,
                after: 1,
                added: 0,
                removed: 0,
                changed: 0,
            },
        }];
        assert!(prepared_ids(&prepared, "ip_groups", "id")
            .contains(&id.to_string()));
    }

    #[test]
    fn certificate_tables_are_the_only_key_match_checks() {
        assert!(is_certificate_table("site_certificates"));
        assert!(!is_certificate_table("visitor_passkeys"));
    }

    fn rule_row(action: &str, mode: &str, expression: &str) -> Value {
        json!({
            "id": Uuid::new_v4(),
            "site_id": Uuid::new_v4(),
            "name": "block admin scanners",
            "expression": expression,
            "action": action,
            "severity": 3,
            "mode": mode,
            "enabled": true,
        })
    }

    /// A fully legal rule row restores untouched.
    #[test]
    fn valid_rule_rows_are_kept() {
        let mut row = rule_row(
            "block",
            "block",
            r#"http.request.uri.path contains "/admin""#,
        );
        assert_eq!(
            RowSanitisation::Keep,
            sanitise_restored_row("rules", &mut row)
        );
        assert_eq!(row.get("skip_rule_id"), Some(&Value::Null));
    }

    /// P0-9: the historical `allow`+`off` combination is repaired to
    /// `monitor` — the same normalisation migration 000096 and the restore
    /// transaction apply — instead of being dropped or restored as-is.
    #[test]
    fn allow_off_rules_are_normalised_to_monitor() {
        let mut row = rule_row(
            "allow",
            "off",
            r#"http.request.headers["user-agent"] contains "friend""#,
        );
        match sanitise_restored_row("rules", &mut row) {
            RowSanitisation::Rewritten(_) => {},
            other => panic!("expected a rewrite, got {other:?}"),
        }
        assert_eq!("monitor", row["mode"]);
    }

    #[test]
    fn invalid_rule_rows_are_skipped_and_named() {
        // allow cannot promise enforcement with mode=block.
        let mut row = rule_row(
            "allow",
            "block",
            r#"http.request.headers["user-agent"] contains "friend""#,
        );
        assert!(matches!(
            sanitise_restored_row("rules", &mut row),
            RowSanitisation::Skip(_)
        ));
        // Unknown mode.
        let mut row = rule_row("block", "enforce", r#"true"#);
        assert!(matches!(
            sanitise_restored_row("rules", &mut row),
            RowSanitisation::Skip(_)
        ));
        // Unknown action.
        let mut row = rule_row("quarantine", "block", r#"true"#);
        assert!(matches!(
            sanitise_restored_row("rules", &mut row),
            RowSanitisation::Skip(_)
        ));
        // An expression the data plane would drop.
        let mut row = rule_row("block", "block", "and and");
        assert!(matches!(
            sanitise_restored_row("rules", &mut row),
            RowSanitisation::Skip(_)
        ));
    }

    /// DR32-07: a skipped row is reported, never silent — its reason must be
    /// non-empty, human-readable and free of raw control characters, because
    /// it travels verbatim into the plan warnings, the per-row warn! log and
    /// the console response.
    #[test]
    fn skipped_rows_carry_a_readable_reason() {
        for (action, mode, expression) in [
            ("block", "enforce", r#"true"#),
            ("quarantine", "block", r#"true"#),
            ("block", "block", "and and"),
        ] {
            let mut row = rule_row(action, mode, expression);
            match sanitise_restored_row("rules", &mut row) {
                RowSanitisation::Skip(reason) => {
                    assert!(
                        !reason.trim().is_empty(),
                        "empty reason for {action}/{mode}"
                    );
                    assert!(
                        reason
                            .chars()
                            .all(|c| c.is_ascii_graphic() || c == ' '),
                        "unprintable reason: {reason:?}"
                    );
                },
                other => {
                    panic!("expected Skip for {action}/{mode}, got {other:?}")
                },
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires a fresh disposable PostgreSQL database"]
    async fn tls_configuration_and_observations_restore_postgres() {
        use sea_orm::{Database, TransactionTrait};
        use sea_orm_migration::MigratorTrait;
        let db = Database::connect(std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap()).await.unwrap();
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let owner = Uuid::new_v4();
        let site = Uuid::new_v4();
        db.execute_unprepared(&format!(
            "INSERT INTO users(id,email,password_hash,created_at,updated_at) VALUES('{owner}','restore-tls@example.test','unused',now(),now());
             INSERT INTO sites(id,user_id,name,domain,created_at,updated_at) VALUES('{site}','{owner}','tls','restore.example.test',now(),now());
             INSERT INTO site_ssl(id,site_id,domain,pq_mode,created_at) VALUES(gen_random_uuid(),'{site}','restore.example.test','off',now());
             INSERT INTO site_upstream_pools(id,site_id,name,pq_mode,created_at) VALUES(gen_random_uuid(),'{site}','origin','require',now());
             UPDATE tls_settings SET downstream_pq_mode='require', upstream_pq_mode='off' WHERE id=1;"
        )).await.unwrap();
        let scope = VersionScope::Deployment;
        let snapshot = crate::config_catalog::capture(&db, scope, true).await.unwrap();
        assert_eq!(snapshot["tables"]["tls_settings"][0]["upstream_pq_mode"], "off");
        let before = prepare_restore(&db, scope, &snapshot, Default::default()).await.unwrap();
        db.execute_unprepared("UPDATE site_ssl SET last_tls_version='TLSv1.3',last_pq=true,last_posture_at=now();
            UPDATE site_upstream_pools SET last_kx_group='X25519',last_pq=false,last_probed_at=now();").await.unwrap();
        assert_eq!(snapshot, crate::config_catalog::capture(&db, scope, true).await.unwrap());
        let after = prepare_restore(&db, scope, &snapshot, Default::default()).await.unwrap();
        assert_eq!(before.state_digest, after.state_digest);
        let mut forged = snapshot.clone();
        forged["tables"]["site_ssl"][0]["last_pq"] = json!(true);
        assert!(prepare_restore(&db, scope, &forged, Default::default()).await.is_err());

        let mut legacy = snapshot.clone();
        legacy["schema"] = json!(6);
        let tables = legacy["tables"].as_object_mut().unwrap();
        tables.remove("tls_settings");
        for table in ["site_ssl", "site_upstream_pools"] {
            tables[table][0].as_object_mut().unwrap().remove("pq_mode");
        }
        let tx = db.begin().await.unwrap();
        let plan = prepare_restore(&tx, scope, &legacy, Default::default()).await.unwrap();
        apply_restore(&tx, plan).await.unwrap();
        tx.commit().await.unwrap();
        let restored = crate::config_catalog::capture(&db, scope, true).await.unwrap();
        assert_eq!(restored["tables"]["site_ssl"][0]["pq_mode"], "prefer");
        assert_eq!(restored["tables"]["site_upstream_pools"][0]["pq_mode"], "inherit");
        assert_eq!(restored["tables"]["tls_settings"], snapshot["tables"]["tls_settings"]);

        db.execute_unprepared("UPDATE tls_settings SET downstream_pq_mode='off', upstream_pq_mode='prefer';").await.unwrap();
        let tx = db.begin().await.unwrap();
        let plan = prepare_restore(&tx, scope, &snapshot, Default::default()).await.unwrap();
        apply_restore(&tx, plan).await.unwrap();
        tx.commit().await.unwrap();
        let restored = crate::config_catalog::capture(&db, scope, true).await.unwrap();
        for t in ["tls_settings", "site_ssl", "site_upstream_pools"] {
            assert_eq!(restored["tables"][t], snapshot["tables"][t]);
        }
    }

    fn exception_row(
        path: &str,
        match_type: &str,
        skip_layers: Value,
    ) -> Value {
        json!({
            "id": Uuid::new_v4(),
            "site_id": Uuid::new_v4(),
            "path": path,
            "match_type": match_type,
            "skip_layers": skip_layers,
            "enabled": true,
        })
    }

    /// A valid path exception is kept, with the list normalisation applied.
    #[test]
    fn valid_path_exceptions_are_kept() {
        let mut row = exception_row(
            "/health",
            "exact",
            json!(["waf", "rate_limit", "waf"]),
        );
        assert_eq!(
            RowSanitisation::Keep,
            sanitise_restored_row("site_path_exceptions", &mut row)
        );
        assert_eq!(json!(["waf", "rate_limit"]), row["skip_layers"]);
    }

    #[test]
    fn invalid_path_exceptions_are_skipped_and_named() {
        // skip_layers must not be empty — an empty list would restore a row
        // that skips nothing but still looks like a bypass in the console.
        let mut row = exception_row("/health", "exact", json!([]));
        assert!(matches!(
            sanitise_restored_row("site_path_exceptions", &mut row),
            RowSanitisation::Skip(_)
        ));
        // Unknown layer names are rejected, not ignored.
        let mut row = exception_row("/health", "exact", json!(["everything"]));
        assert!(matches!(
            sanitise_restored_row("site_path_exceptions", &mut row),
            RowSanitisation::Skip(_)
        ));
        // A regex that does not compile.
        let mut row = exception_row("(", "regex", json!(["waf"]));
        assert!(matches!(
            sanitise_restored_row("site_path_exceptions", &mut row),
            RowSanitisation::Skip(_)
        ));
        // A wildcard needs one trailing `*`.
        let mut row =
            exception_row("/api/*/status", "wildcard", json!(["waf"]));
        assert!(matches!(
            sanitise_restored_row("site_path_exceptions", &mut row),
            RowSanitisation::Skip(_)
        ));
    }

    /// Tables without row-level validation pass through untouched.
    #[test]
    fn other_tables_are_not_touched() {
        let mut row = json!({"id": 1, "anything": "goes"});
        assert_eq!(
            RowSanitisation::Keep,
            sanitise_restored_row("sites", &mut row)
        );
    }

    fn scope_row(table: &str, path: &str, match_type: &str) -> Value {
        let mut row = json!({
            "id": Uuid::new_v4(),
            "site_id": Uuid::new_v4(),
            "match_type": match_type,
        });
        if !path.is_empty() {
            row["path"] = json!(path);
        }
        if table == "site_path_exceptions" {
            row["skip_layers"] = json!([]);
        }
        row
    }

    /// DR-03: the row-to-requirement mapping must agree with the write-path
    /// gate — a whole-site scope (empty or absent `path`) is ungated, any
    /// non-empty scope needs the path-filter feature, and regex additionally
    /// needs the matcher.
    #[test]
    fn restored_rows_map_to_the_same_requirements_as_the_write_path() {
        for table in [
            "ip_access_rules",
            "geo_rules",
            "site_basic_auth",
            "site_oidc",
        ] {
            // Whole-site scope: no requirement, not even for a 0.32.16 agent.
            assert!(
                row_scope_requirements(table, &scope_row(table, "", "prefix"))
                    .is_empty(),
                "{table} with an empty path must not be gated"
            );
            // No `path` column at all (v1 snapshot shape): not gated either.
            let mut row = scope_row(table, "", "prefix");
            row.as_object_mut()
                .expect("scope_row builds an object")
                .remove("path");
            assert!(
                row_scope_requirements(table, &row).is_empty(),
                "{table} with no path column must not be gated"
            );
            // Non-empty scope: needs the path-filter feature.
            assert_eq!(
                row_scope_requirements(
                    table,
                    &scope_row(table, "/admin", "prefix")
                ),
                vec![ScopeRequirement {
                    min: crate::api::capabilities::MIN_AGENT_PATH_SCOPES,
                    label: crate::api::capabilities::PATH_SCOPE_LABEL
                }],
                "{table} with a scope must require path scopes"
            );
        }

        // A regex path exception needs the matcher.
        let mut row = scope_row("site_path_exceptions", "/api/.*", "regex");
        row["skip_layers"] = json!(["waf"]);
        let requirements = row_scope_requirements("site_path_exceptions", &row);
        assert_eq!(requirements.len(), 2);
        assert_eq!(requirements[0].min, "0.32.21");
        assert_eq!(requirements[1].min, "0.32.20");

        // Plain prefix exception without skip_layers: ungated.
        let row = scope_row("site_path_exceptions", "/health", "prefix");
        assert!(row_scope_requirements("site_path_exceptions", &row).is_empty());

        // Unrelated tables are never gated.
        assert!(row_scope_requirements("rules", &json!({})).is_empty());
    }

    /// DR-03: the rejection names the site, the agent, its version, the
    /// missing capability and the minimum — everything an operator needs to
    /// fix the fleet.
    #[test]
    fn rejection_message_names_site_agent_version_and_minimum() {
        let message = restore_rejection_message(
            "pursearea.cn",
            "edge-1",
            "0.32.16",
            &ScopeRequirement {
                min: "0.32.21",
                label: "canonical path matching",
            },
        );
        assert_eq!(
            message,
            "restore rejected: site pursearea.cn needs agent >= 0.32.21 \
             for canonical path matching, but agent edge-1 reports 0.32.16"
        );
    }

    /// A restored row whose site cannot be resolved still gates on the id.
    #[test]
    fn unknown_sites_fall_back_to_their_id_in_the_rejection() {
        let site_id = Uuid::new_v4();
        let site = site_domains_for(&[json!({
            "id": site_id,
            // No `domain` column: restore rejection must still identify it.
        })]);
        assert_eq!(
            site.get(&site_id).map(String::as_str),
            Some(site_id.to_string().as_str())
        );
    }
}
