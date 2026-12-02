//! Site-level self-signed certificates.
//!
//! `site_ssl.self_signed` used to be a flag the control plane stored and the
//! data plane ignored. A site that enabled HTTPS in "self-signed" mode pushed a
//! TLS listener with no certificate at all, so every handshake died with
//! `tls_choose_sigalg: no suitable signature algorithm` while the console
//! promised "PingWAF issues and renews a certificate automatically".
//!
//! The control plane now issues the leaf itself and stores it in
//! `site_ssl.cert_pem/key_pem` — the same columns an uploaded certificate uses,
//! which is what the data plane already serves, so no agent change is needed
//! and remote agents receive it in the normal rule bundle.
//!
//! Everything here is pure (PEM in, PEM out, no database), so the decision
//! logic can be unit-tested without a control plane.

use chrono::{DateTime, Duration, Utc};
use x509_parser::extensions::GeneralName;

use crate::pki::mtls::{parse_pem_block, parse_x509, MtlsError};
use crate::pki::tls::generate_self_signed;

/// Issuer recorded on every certificate this module generates. It is also how
/// the write path recognises its own material: an operator-uploaded PEM must
/// never be deleted because the site switched to another source.
pub const SELF_SIGNED_ISSUER: &str = "PingWAF Self-Signed";

/// Lifetime of a generated site certificate.
///
/// Deliberately shorter than the dashboard's 825 days: this leaf is replaced
/// automatically, and a shorter life keeps a compromised key's window small.
pub const SITE_CERT_DAYS: i64 = 365;

/// How close to expiry a generated certificate is renewed.
pub const RENEW_BEFORE_DAYS: i64 = 30;

/// The material a self-signed site is served with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub expires_at: DateTime<Utc>,
}

/// What a posture write should do with the row's certificate columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertAction {
    /// Leave the stored material alone.
    Keep,
    /// Store freshly issued material.
    Set(IssuedCert),
    /// Drop material this module generated (the site moved to another source).
    Clear,
}

/// The certificate columns a `site_ssl` row already carries.
#[derive(Debug, Clone, Copy, Default)]
pub struct StoredCert<'a> {
    pub issuer: Option<&'a str>,
    pub cert_pem: Option<&'a str>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Whether the stored issuer names a certificate this module generated.
pub fn is_generated(issuer: Option<&str>) -> bool {
    issuer.is_some_and(|value| value.trim() == SELF_SIGNED_ISSUER)
}

/// The hostnames a site is served under, normalised for a SAN list.
///
/// Order is kept (primary domain first) and duplicates are dropped: a site
/// whose alternate list repeats the primary would otherwise get an invalid
/// certificate with two identical SAN entries.
pub fn hostnames(domain: &str, alternates: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::with_capacity(alternates.len() + 1);
    for raw in
        std::iter::once(domain).chain(alternates.iter().map(String::as_str))
    {
        let name = raw.trim().to_ascii_lowercase();
        if name.is_empty() || names.contains(&name) {
            continue;
        }
        names.push(name);
    }
    names
}

/// Issues a leaf certificate covering every hostname the site answers on.
pub fn issue(
    domain: &str,
    alternates: &[String],
    days: i64,
) -> Result<IssuedCert, MtlsError> {
    let names = hostnames(domain, alternates);
    let common_name = names.first().map(String::as_str).unwrap_or(domain);
    let material = generate_self_signed(common_name, &names, days)?;
    let key_pem = material.key_pem.ok_or_else(|| {
        MtlsError::Certificate(
            "the generated certificate has no private key".to_string(),
        )
    })?;
    let expires_at = DateTime::<Utc>::from_timestamp(
        material.meta.not_after.unix_timestamp(),
        0,
    )
    .ok_or_else(|| {
        MtlsError::Certificate(
            "the generated certificate has an invalid expiry".to_string(),
        )
    })?;
    Ok(IssuedCert {
        cert_pem: material.cert_pem,
        key_pem,
        expires_at,
    })
}

/// Whether a certificate is close enough to expiry to be replaced.
///
/// A row without an expiry cannot be planned around and is renewed too: that
/// is also how a row that predates this behaviour gets its first certificate.
pub fn needs_renewal(
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    days_before: i64,
) -> bool {
    match expires_at {
        None => true,
        Some(expires_at) => expires_at <= now + Duration::days(days_before),
    }
}

/// The DNS names a PEM certificate carries, lowercased.
fn cert_hostnames(cert_pem: &str) -> Option<Vec<String>> {
    let block = parse_pem_block(cert_pem).ok()?;
    let cert = parse_x509(&block).ok()?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                names.push(dns.to_ascii_lowercase());
            }
        }
    }
    Some(names)
}

/// Whether the stored certificate still covers exactly the site's hostnames.
///
/// An exact set comparison, not a wildcard match: this module only ever
/// generates the hostnames themselves, so a mismatch means the site's domains
/// changed and the certificate has to be reissued.
pub(crate) fn covers(cert_pem: &str, names: &[String]) -> bool {
    let Some(stored) = cert_hostnames(cert_pem) else {
        return false;
    };
    if stored.len() != names.len() {
        return false;
    }
    names
        .iter()
        .all(|name| stored.iter().any(|held| held == name))
}

/// Whether the certificate source a site is switching to can already serve.
///
/// A site leaves self-signed mode as soon as the operator selects a certificate
/// row or starts an ACME order, but "selected" is not the same as "servable": a
/// freshly created ACME row carries no PEM until the order completes, and an
/// uploaded row can be selected before its material arrives. Releasing the
/// generated leaf at that point leaves the site with no certificate anywhere,
/// so the edge pushes an HTTPS listener with nothing to present and every
/// handshake for that host fails (issue #132) — Cloudflare reports 525,
/// browsers `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`.
///
/// The material is therefore only released once the replacement really carries
/// a key pair; until then the generated leaf keeps the site reachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    /// The selected row (or an upload in the same request) carries a complete
    /// PEM pair, so the generated leaf is no longer needed.
    Ready,
    /// Nothing servable yet (a pending ACME order, or a selected row without
    /// material): keep the generated leaf as the fallback.
    Pending,
}

/// Whether the generated leaf stored on a row still serves the site as-is.
///
/// Deliberately independent of self-signed *mode*: a site whose selected
/// certificate or ACME order is still pending is served by this leaf as its
/// fallback, and the same "covers the hostnames and is not close to expiry"
/// rule decides whether it has to be (re)issued.
fn generated_is_usable(
    domain: &str,
    alternates: &[String],
    stored: StoredCert<'_>,
    now: DateTime<Utc>,
) -> bool {
    if !is_generated(stored.issuer) {
        return false;
    }
    let names = hostnames(domain, alternates);
    stored.cert_pem.is_some_and(|pem| covers(pem, &names))
        && !needs_renewal(stored.expires_at, now, RENEW_BEFORE_DAYS)
}

/// Decides what a posture write does with the certificate columns.
///
/// Precedence is the caller's job for anything beyond the generated material
/// (an upload, a selected certificate row or an ACME order all arrive as
/// `self_signed == false`), so this only has to answer "issue, keep or clear".
///
/// The invariant the non-self-signed branch enforces is the fix for issue
/// #132: an HTTPS site must never be left without material the edge can serve.
/// A replacement that cannot serve yet keeps (or gets) a generated leaf as the
/// fallback; the leaf is released only once the replacement really carries a
/// key pair.
pub fn resolve(
    self_signed: bool,
    domain: &str,
    alternates: &[String],
    stored: StoredCert<'_>,
    replacement: Replacement,
    now: DateTime<Utc>,
) -> Result<CertAction, MtlsError> {
    if !self_signed {
        if is_generated(stored.issuer) {
            // The operator's switch takes effect only when the replacement can
            // actually present a certificate; until then the leaf is what
            // keeps the site reachable.
            if replacement == Replacement::Ready {
                return Ok(CertAction::Clear);
            }
            return Ok(
                if generated_is_usable(domain, alternates, stored, now) {
                    CertAction::Keep
                } else {
                    CertAction::Set(issue(domain, alternates, SITE_CERT_DAYS)?)
                },
            );
        }
        // Material the operator owns (an uploaded PEM on the posture row) is
        // never replaced by a generated leaf.
        if stored.cert_pem.is_some_and(|pem| !pem.trim().is_empty()) {
            return Ok(CertAction::Keep);
        }
        // Nothing servable anywhere: a row that predates this rule, or a
        // selection that arrived without material. Issue a leaf now instead of
        // waiting for the repair pass — an HTTPS site without a certificate
        // fails every handshake in the meantime.
        return Ok(if replacement == Replacement::Ready {
            CertAction::Keep
        } else {
            CertAction::Set(issue(domain, alternates, SITE_CERT_DAYS)?)
        });
    }

    if generated_is_usable(domain, alternates, stored, now) {
        return Ok(CertAction::Keep);
    }
    Ok(CertAction::Set(issue(domain, alternates, SITE_CERT_DAYS)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap()
    }

    #[test]
    fn hostnames_are_normalised_and_deduplicated() {
        let names = hostnames(
            " Example.COM ",
            &[
                "www.example.com".to_string(),
                "EXAMPLE.com".to_string(),
                "".to_string(),
                "  ".to_string(),
            ],
        );
        assert_eq!(names, vec!["example.com", "www.example.com"]);
    }

    #[test]
    fn an_issued_certificate_covers_every_site_hostname() {
        let issued = issue(
            "example.com",
            &["www.example.com".to_string()],
            SITE_CERT_DAYS,
        )
        .unwrap();
        let names = cert_hostnames(&issued.cert_pem).unwrap();
        assert!(names.contains(&"example.com".to_string()));
        assert!(names.contains(&"www.example.com".to_string()));
        // A leaf, not a CA: browsers must not treat it as a trust anchor.
        // rcgen omits the extension entirely for `IsCa::NoCa`, so absence is
        // the expected encoding and only a present `CA:TRUE` is a failure.
        let block = parse_pem_block(&issued.cert_pem).unwrap();
        let cert = parse_x509(&block).unwrap();
        if let Ok(Some(ca)) = cert.basic_constraints() {
            assert!(
                !ca.value.ca,
                "a generated site certificate must not be a CA"
            );
        }
        // And it has to be usable as a server certificate.
        let eku = cert.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.server_auth);
        assert!(issued.expires_at > now());
    }

    #[test]
    fn renewal_is_due_only_inside_the_window() {
        let expiring = now() + Duration::days(RENEW_BEFORE_DAYS - 1);
        let healthy = now() + Duration::days(RENEW_BEFORE_DAYS + 1);
        assert!(needs_renewal(Some(expiring), now(), RENEW_BEFORE_DAYS));
        assert!(!needs_renewal(Some(healthy), now(), RENEW_BEFORE_DAYS));
        // No expiry is a row that cannot be planned around: renew it.
        assert!(needs_renewal(None, now(), RENEW_BEFORE_DAYS));
    }

    #[test]
    fn switching_to_self_signed_issues_a_certificate() {
        let action = resolve(
            true,
            "example.com",
            &[],
            StoredCert::default(),
            Replacement::Pending,
            now(),
        )
        .unwrap();
        assert!(matches!(action, CertAction::Set(_)));
    }

    #[test]
    fn a_fresh_generated_certificate_is_kept() {
        let issued = issue("example.com", &[], SITE_CERT_DAYS).unwrap();
        let action = resolve(
            true,
            "example.com",
            &[],
            StoredCert {
                issuer: Some(SELF_SIGNED_ISSUER),
                cert_pem: Some(&issued.cert_pem),
                expires_at: Some(issued.expires_at),
            },
            Replacement::Pending,
            now(),
        )
        .unwrap();
        assert_eq!(action, CertAction::Keep);
    }

    #[test]
    fn a_changed_hostname_set_reissues() {
        let issued = issue("example.com", &[], SITE_CERT_DAYS).unwrap();
        let action = resolve(
            true,
            "example.com",
            &["www.example.com".to_string()],
            StoredCert {
                issuer: Some(SELF_SIGNED_ISSUER),
                cert_pem: Some(&issued.cert_pem),
                expires_at: Some(issued.expires_at),
            },
            Replacement::Pending,
            now(),
        )
        .unwrap();
        assert!(matches!(action, CertAction::Set(_)));
    }

    #[test]
    fn an_expiring_certificate_is_reissued() {
        let issued = issue("example.com", &[], SITE_CERT_DAYS).unwrap();
        let action = resolve(
            true,
            "example.com",
            &[],
            StoredCert {
                issuer: Some(SELF_SIGNED_ISSUER),
                cert_pem: Some(&issued.cert_pem),
                expires_at: Some(now() + Duration::days(1)),
            },
            Replacement::Pending,
            now(),
        )
        .unwrap();
        assert!(matches!(action, CertAction::Set(_)));
    }

    #[test]
    fn leaving_self_signed_clears_only_generated_material() {
        let generated = resolve(
            false,
            "example.com",
            &[],
            StoredCert {
                issuer: Some(SELF_SIGNED_ISSUER),
                cert_pem: Some("pem"),
                expires_at: None,
            },
            Replacement::Ready,
            now(),
        )
        .unwrap();
        assert_eq!(generated, CertAction::Clear);

        let uploaded = resolve(
            false,
            "example.com",
            &[],
            StoredCert {
                issuer: Some("Let's Encrypt"),
                cert_pem: Some("pem"),
                expires_at: None,
            },
            Replacement::Ready,
            now(),
        )
        .unwrap();
        assert_eq!(uploaded, CertAction::Keep);
    }

    /// Issue #132: selecting an ACME certificate (or a row whose PEM has not
    /// arrived) used to release the generated leaf immediately. The site then
    /// had no certificate anywhere — the pending order was the only source and
    /// it had nothing yet — so the edge pushed a TLS listener with no material
    /// and every handshake for that host failed with Cloudflare 525 /
    /// `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`.
    ///
    /// The generated leaf has to keep serving until the replacement can.
    #[test]
    fn a_pending_replacement_keeps_the_generated_leaf_serving() {
        let issued = issue("sub.example.com", &[], SITE_CERT_DAYS).unwrap();
        let pending = resolve(
            false,
            "sub.example.com",
            &[],
            StoredCert {
                issuer: Some(SELF_SIGNED_ISSUER),
                cert_pem: Some(&issued.cert_pem),
                expires_at: Some(issued.expires_at),
            },
            Replacement::Pending,
            now(),
        )
        .unwrap();
        assert_eq!(
            pending,
            CertAction::Keep,
            "a selected-but-unservable certificate must not take TLS down"
        );
    }

    /// A site that enables HTTPS while its replacement cannot serve and has no
    /// leaf of its own (a row that predates this rule, or a selection that arrived
    /// without material) gets one issued immediately rather than waiting for the
    /// repair pass — an HTTPS site without a certificate fails every handshake.
    #[test]
    fn a_pending_replacement_without_material_gets_a_fallback_leaf() {
        let action = resolve(
            false,
            "sub.example.com",
            &[],
            StoredCert::default(),
            Replacement::Pending,
            now(),
        )
        .unwrap();
        assert!(matches!(action, CertAction::Set(_)));
    }

    /// Material the operator uploaded onto the posture row itself is never replaced
    /// by a generated leaf, even while a selection is still pending.
    #[test]
    fn an_uploaded_inline_certificate_survives_a_pending_selection() {
        let action = resolve(
            false,
            "sub.example.com",
            &[],
            StoredCert {
                issuer: Some("Let's Encrypt"),
                cert_pem: Some("-----BEGIN CERTIFICATE-----"),
                expires_at: None,
            },
            Replacement::Pending,
            now(),
        )
        .unwrap();
        assert_eq!(action, CertAction::Keep);
    }

    /// A fallback leaf that no longer covers the site's hostnames (the domain was
    /// edited) is reissued, so the fallback keeps matching the site it serves.
    #[test]
    fn a_fallback_leaf_for_the_old_hostnames_is_reissued() {
        let issued = issue("old.example.com", &[], SITE_CERT_DAYS).unwrap();
        let action = resolve(
            false,
            "sub.example.com",
            &[],
            StoredCert {
                issuer: Some(SELF_SIGNED_ISSUER),
                cert_pem: Some(&issued.cert_pem),
                expires_at: Some(issued.expires_at),
            },
            Replacement::Pending,
            now(),
        )
        .unwrap();
        assert!(matches!(action, CertAction::Set(_)));
    }

    /// Once the replacement really carries a key pair, the fallback leaf is
    /// released exactly as before — otherwise the operator's switch would look
    /// ignored (the data plane prefers the inline PEM over a selected row).
    #[test]
    fn a_ready_replacement_releases_the_generated_leaf() {
        let ready = resolve(
            false,
            "sub.example.com",
            &[],
            StoredCert {
                issuer: Some(SELF_SIGNED_ISSUER),
                cert_pem: Some("pem"),
                expires_at: None,
            },
            Replacement::Ready,
            now(),
        )
        .unwrap();
        assert_eq!(ready, CertAction::Clear);
    }

    #[test]
    fn a_foreign_certificate_under_self_signed_is_replaced() {
        let action = resolve(
            true,
            "example.com",
            &[],
            StoredCert {
                issuer: Some("Let's Encrypt"),
                cert_pem: Some("pem"),
                expires_at: Some(now() + Duration::days(90)),
            },
            Replacement::Pending,
            now(),
        )
        .unwrap();
        assert!(matches!(action, CertAction::Set(_)));
    }
}
