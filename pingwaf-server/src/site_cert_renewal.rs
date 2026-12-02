//! Issues and renews the self-signed certificates sites are served with.
//!
//! Two passes share one scan. The boot pass fills in material for rows that
//! enabled HTTPS before the control plane issued leaves — including the ones
//! the `site_ssl_self_signed_backfill` migration flags — so an upgraded
//! deployment stops failing every handshake without an operator clicking
//! anything. The hourly pass renews leaves close to expiry.
//!
//! Both write `site_ssl.cert_pem/key_pem`, the columns an uploaded certificate
//! uses and the only ones the data plane reads, so no agent-side change is
//! involved and remote agents receive the material in the normal bundle.

use std::time::Duration;

use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DbErr,
    EntityTrait, QueryFilter, QuerySelect, Set, TransactionTrait,
};
use tokio::task::JoinHandle;

use crate::api::state::AppState;
use crate::models::{site, site_certificates, site_ssl};
use crate::site_cert::{self, CertAction, StoredCert};

/// One scan per hour. A generated leaf lives a year and renews with a month to
/// spare, so the exact interval is not load-bearing.
const SCAN_INTERVAL: Duration = Duration::from_secs(3600);

/// Spawns the hourly renewal pass; the handle is detached by the caller.
pub fn spawn(state: AppState) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SCAN_INTERVAL).await;
            match reconcile(&state).await {
                Ok(0) => {},
                Ok(count) => {
                    tracing::info!(
                        count,
                        "renewed self-signed site certificates"
                    )
                },
                Err(err) => tracing::warn!(
                    error = %err,
                    "self-signed certificate renewal scan failed"
                ),
            }
        }
    })
}

/// Issues or renews every generated site certificate that needs it.
///
/// Two shapes are ours to maintain:
///
/// * a site in self-signed mode, and
/// * a site whose selected certificate or ACME order cannot serve yet — the
///   generated leaf is its fallback (issue #132), and it has to keep covering
///   the site's hostnames and stay inside its renewal window.
///
/// A site whose own material is servable (an upload, a delivered ACME PEM, a
/// selected row with a key pair) is left untouched. Returns how many rows were
/// written. A single unreadable row is logged and skipped: one bad site must
/// not stop the rest of the fleet from renewing.
pub async fn reconcile(state: &AppState) -> Result<usize, DbErr> {
    // `self_signed` implies `https_enabled` through the API, but a row written
    // by an older version may disagree; both shapes are scanned.
    let rows = site_ssl::Entity::find()
        .filter(
            Condition::any()
                .add(site_ssl::Column::SelfSigned.eq(true))
                .add(site_ssl::Column::HttpsEnabled.eq(true)),
        )
        .all(&state.db)
        .await?;
    let mut written = 0;

    for row in rows {
        let tx = state.db.begin().await?;
        let Some(site) =
            site::Entity::find_by_id(row.site_id).lock_exclusive().one(&tx).await?
        else {
            // The FK cascades, so this is a torn read, not a real state.
            continue;
        };
        match issue_if_needed(&tx, &site).await {
            Ok(changed) => {
                if changed {
                    crate::config_history::commit_site_change(tx, site.id, "site-cert-renewal").await?;
                    written += 1;
                } else {
                    tx.commit().await?;
                }
            },
            Err(err) => tracing::warn!(
                site_id = %site.id,
                error = %err,
                "cannot issue a self-signed site certificate"
            ),
        }
    }

    if written > 0 {
        // Agents only reload on a version change; without this the new
        // material would sit in the database until the next unrelated edit.
        crate::grpc::notify_all_config_changed(
            state,
            Some("site-cert-renewal"),
        )
        .await;
    }
    Ok(written)
}

/// Issues or renews the generated leaf one site is served with, when needed.
///
/// Returns whether a row was written. A site that has servable material of its
/// own — an uploaded pair, a selected certificate that carries one — is left
/// alone, so callers may pass any site (the clone path does).
///
/// The repair case matters as much as the renewal one: a site that enabled
/// HTTPS while its replacement could not serve (or whose leaf a previous
/// version released too early) has no material at all, and the edge then fails
/// every handshake for it. A leaf is issued here so an upgraded deployment
/// recovers without an operator clicking anything.
pub(crate) async fn issue_if_needed<C: ConnectionTrait>(
    db: &C,
    site: &site::Model,
) -> Result<bool, DbErr> {
    if !site.allows_certificate_issuance() { return Ok(false); }
    let Some(row) = site_ssl::Entity::find()
        .filter(site_ssl::Column::SiteId.eq(site.id))
        .lock_exclusive()
        .one(db)
        .await?
    else {
        return Ok(false);
    };

    // A selected certificate that can already serve owns the handshake; the
    // generated leaf would never be presented.
    if !row.self_signed && !row.https_enabled {
        return Ok(false);
    }
    if let Some(cert_id) = row.certificate_id {
        let selected = site_certificates::Entity::find_by_id(cert_id)
            .one(db)
            .await?;
        if selected.as_ref().is_some_and(has_pem_pair) {
            return Ok(false);
        }
    }

    // Material the operator uploaded onto the posture row itself is theirs.
    let inline = row.cert_pem.as_deref().filter(|pem| !pem.trim().is_empty()
        && row.key_pem.as_deref().is_some_and(|key| !key.trim().is_empty()));
    if inline.is_some() && !site_cert::is_generated(row.issuer.as_deref()) {
        return Ok(false);
    }

    let stored = StoredCert {
        issuer: row.issuer.as_deref(),
        cert_pem: inline,
        expires_at: row.expires_at,
    };
    // Self-signed mode and fallback mode share the same material rule: keep a
    // leaf that covers the hostnames and is not close to expiry, issue
    // otherwise. `Replacement::Pending` says "the replacement is not serving
    // yet", which is exactly why the leaf is (or is about to become) needed.
    let action = site_cert::resolve(
        true,
        &site.domain,
        &site.alternate_domains,
        stored,
        site_cert::Replacement::Pending,
        Utc::now(),
    )
    .map_err(|err| DbErr::Custom(err.to_string()))?;
    let CertAction::Set(cert) = action else {
        return Ok(false);
    };

    let site_id = row.site_id;
    let mut active: site_ssl::ActiveModel = row.into();
    active.cert_pem = Set(Some(cert.cert_pem));
    active.key_pem = Set(Some(cert.key_pem));
    active.issuer = Set(Some(site_cert::SELF_SIGNED_ISSUER.to_string()));
    active.expires_at = Set(Some(cert.expires_at));
    active.update(db).await?;

    tracing::info!(
        %site_id,
        expires = %cert.expires_at,
        "issued a self-signed site certificate"
    );
    Ok(true)
}

/// Whether a certificate row carries a complete PEM pair.
fn has_pem_pair(cert: &site_certificates::Model) -> bool {
    cert.cert_pem
        .as_deref()
        .is_some_and(|pem| !pem.trim().is_empty())
        && cert
            .key_pem
            .as_deref()
            .is_some_and(|pem| !pem.trim().is_empty())
}
