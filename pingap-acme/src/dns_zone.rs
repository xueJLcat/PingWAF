// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The one place a DNS-01 TXT record's zone and relative name are worked out.
//!
//! Three names are easy to conflate and must not be:
//!
//! 1. the full record name (`_acme-challenge.mh.example.com`),
//! 2. the registrable domain from the public suffix list (`example.com`),
//! 3. the zone the DNS provider actually hosts, which may be a delegated
//!    subdomain (`mh.example.com`) or the registrable domain.
//!
//! The public suffix list can only answer (2). A provider that hosts
//! `mh.example.com` as its own zone refuses a record for `example.com`, and a
//! provider that only hosts `example.com` refuses `mh.example.com`. Providers
//! therefore resolve (3) against the zones they actually host, longest match
//! first, and this module turns the result into the `(zone, rr)` pair every
//! provider API takes. No provider may split the record name itself.

use super::{Error, LOG_TARGET, Result};
use std::fmt::Display;
use tracing::warn;

/// The record type of every ACME DNS-01 challenge.
pub(crate) const TXT_RECORD_TYPE: &str = "TXT";

/// A fully resolved DNS TXT record.
///
/// `zone` + `rr` is what a DNS provider API calls `DomainName` + `RR` (Aliyun,
/// DNSPod) or the zone id + record name (Cloudflare, Huawei, Route 53); `fqdn`
/// is kept so the same record can be sent whole to APIs that take the full
/// name, and `value` so cleanup removes exactly the value this order added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnsRecord {
    /// Full record name, lower case and without a trailing dot.
    pub fqdn: String,
    /// The provider's hosted zone, a label-boundary suffix of `fqdn`.
    pub zone: String,
    /// `fqdn` relative to `zone` (`_acme-challenge.mh`).
    pub rr: String,
    /// Always `TXT` for ACME DNS-01.
    pub record_type: String,
    /// The TXT value (the challenge's key authorization digest).
    pub value: String,
}

impl DnsRecord {
    /// Builds a record once the provider has resolved its hosted zone.
    pub(crate) fn new(
        provider: &str,
        fqdn: &str,
        zone: &str,
        value: &str,
    ) -> Result<Self> {
        let fqdn = normalize_name(provider, fqdn)?;
        let zone = normalize_name(provider, zone)?;
        let rr = relative_name(provider, &fqdn, &zone)?;
        Ok(Self {
            fqdn,
            zone,
            rr,
            record_type: TXT_RECORD_TYPE.to_string(),
            value: value.to_string(),
        })
    }
}

/// A parsed ACME TXT record name before the provider has resolved the zone.
///
/// Parsing is deliberately separate from zone resolution: the public suffix
/// list narrows the candidates, the provider decides which one it hosts.
#[derive(Debug, Clone)]
pub(crate) struct RecordName {
    fqdn: String,
    candidates: Vec<String>,
}

impl RecordName {
    /// Parses and normalizes the full record name.
    pub(crate) fn parse(provider: &str, fqdn: &str) -> Result<Self> {
        let fqdn = normalize_name(provider, fqdn)?;
        let candidates = candidate_zones(provider, &fqdn)?;
        Ok(Self { fqdn, candidates })
    }

    /// The normalized full record name.
    pub(crate) fn fqdn(&self) -> &str {
        &self.fqdn
    }

    /// Candidate hosted zones, longest first.
    ///
    /// The list ends at the registrable domain: a provider cannot host a
    /// public suffix, and a zone above the registrable domain would not
    /// contain the record under its own delegation.
    pub(crate) fn candidates(&self) -> &[String] {
        &self.candidates
    }

    /// Builds the record for a chosen zone.
    pub(crate) fn record(
        &self,
        provider: &str,
        zone: &str,
        value: &str,
    ) -> Result<DnsRecord> {
        DnsRecord::new(provider, &self.fqdn, zone, value)
    }
}

/// Normalizes a DNS name: lower case, no trailing dot, valid labels.
///
/// DNS is case insensitive, so the lower-case form is what gets compared
/// against the provider's zone list and what ACME expects in the TXT value's
/// name. A trailing dot (the absolute form) is accepted and removed.
pub(crate) fn normalize_name(provider: &str, name: &str) -> Result<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return Err(invalid_name(
            provider,
            &name,
            "empty or longer than 253 bytes",
        ));
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid_name(
                provider,
                &name,
                "a label is empty or longer than 63 bytes",
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid_name(
                provider,
                &name,
                "a label starts or ends with a hyphen",
            ));
        }
        if !label.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
        }) {
            return Err(invalid_name(
                provider,
                &name,
                "a label has a character outside [a-z0-9_-]",
            ));
        }
    }
    Ok(name)
}

/// The registrable domain of `name`, from the compiled-in public suffix list.
///
/// `None` for a name that is itself a public suffix (`com`), a single label
/// (`localhost`), or otherwise has no registrable part.
pub(crate) fn registrable_domain(name: &str) -> Option<String> {
    psl::domain_str(name).map(str::to_string)
}

/// Candidate hosted zones for `fqdn`, longest first.
///
/// For `_acme-challenge.api.mh.example.com` this is
/// `[api.mh.example.com, mh.example.com, example.com]`. The full record name
/// is never a candidate: the relative name would be empty.
pub(crate) fn candidate_zones(
    provider: &str,
    fqdn: &str,
) -> Result<Vec<String>> {
    let fqdn = normalize_name(provider, fqdn)?;
    let Some(registrable) = registrable_domain(&fqdn) else {
        return Err(invalid_name(
            provider,
            &fqdn,
            "no registrable domain under the public suffix list",
        ));
    };
    let suffix = format!(".{registrable}");
    let mut candidates = Vec::new();
    let mut name = fqdn.as_str();
    while let Some((_, parent)) = name.split_once('.') {
        if parent == registrable || parent.ends_with(&suffix) {
            candidates.push(parent.to_string());
        }
        name = parent;
    }
    if candidates.is_empty() {
        return Err(invalid_name(
            provider,
            &fqdn,
            "the record name has no label below its registrable domain",
        ));
    }
    Ok(candidates)
}

/// Picks the longest hosted zone in `available` that contains `fqdn`.
///
/// `available` pairs each zone name with whatever the provider needs to act
/// on it (a zone id, a record id, ...). The match is on label boundaries, so
/// `ample.com` never matches `example.com`. A duplicate zone name fails
/// closed: two hosted zones with one name are an ambiguous account and the
/// record could land in either.
pub(crate) fn select_zone<'a, T>(
    provider: &str,
    fqdn: &str,
    available: &'a [(String, T)],
) -> Result<(&'a str, &'a T)> {
    let fqdn = normalize_name(provider, fqdn)?;
    let candidates = candidate_zones(provider, &fqdn)?;
    let mut matching: Vec<_> = available
        .iter()
        .filter(|(zone, _)| {
            candidates.iter().any(|candidate| candidate == zone)
        })
        .collect();
    matching.sort_unstable_by_key(|(zone, _)| std::cmp::Reverse(zone.len()));
    let Some(best) = matching.first() else {
        return Err(no_zone_error(provider, &fqdn, &candidates, available));
    };
    let best_name = best.0.as_str();
    if matching
        .iter()
        .filter(|(zone, _)| zone.as_str() == best_name)
        .count()
        > 1
    {
        return Err(fail(
            provider,
            "zone_lookup",
            best_name,
            "multiple hosted zones share this name; pin the zone or remove the duplicate",
        ));
    }
    Ok((best_name, &best.1))
}

/// The answer of one candidate-zone probe.
pub(crate) enum ZoneProbe<T> {
    /// The provider hosts the zone; `T` is what its API returned for it.
    Found(T),
    /// The provider says it does not host this zone; try the parent.
    NotHosted,
    /// The provider would not say: a credential scoped to one domain, a
    /// rate limit, or an API failure. The parent is still tried, but if
    /// nothing matches the error carries this refusal instead of claiming
    /// that no zone exists.
    Unknown(String),
}

/// Resolves the hosted zone by asking the provider about each candidate,
/// longest first.
///
/// `probe` receives the fully built record for a candidate zone and reports
/// whether the provider hosts it. Trying the longest candidate first is what
/// makes an independently delegated subdomain (`mh.example.com`) win over its
/// parent (`example.com`), while an account that only hosts the parent still
/// works.
///
/// This probes the provider's own API (by creating the record where there is
/// no zone list call the credential may make); the first accepted candidate
/// is the one that owns the record.
pub(crate) async fn resolve_zone<T, F, Fut>(
    provider: &str,
    name: &RecordName,
    value: &str,
    mut probe: F,
) -> Result<(DnsRecord, T)>
where
    F: FnMut(DnsRecord) -> Fut,
    Fut: std::future::Future<Output = Result<ZoneProbe<T>>>,
{
    let mut unknown = None;
    for zone in name.candidates() {
        let record = name.record(provider, zone, value)?;
        match probe(record.clone()).await? {
            ZoneProbe::Found(payload) => {
                if let Some((zone, reason)) = &unknown {
                    warn!(
                        target: LOG_TARGET,
                        provider,
                        skipped_zone = zone,
                        zone = record.zone,
                        reason,
                        "the provider could not confirm the longer candidate zone; using the shorter hosted zone it accepted"
                    );
                }
                return Ok((record, payload));
            },
            ZoneProbe::NotHosted => {},
            ZoneProbe::Unknown(reason) => {
                unknown = Some((zone.clone(), reason));
            },
        }
    }
    let detail = match unknown {
        Some((zone, reason)) => {
            format!("; the provider could not answer for zone {zone}: {reason}")
        },
        None => String::new(),
    };
    Err(fail(
        provider,
        "zone_lookup",
        "",
        format!(
            "the provider does not host any zone of {}; candidates tried: [{}]{detail}. \
             A subdomain delegated to this provider needs its own hosted zone; otherwise \
             grant the credential permission to list or query zones so the longest match can be selected",
            name.fqdn(),
            name.candidates().join(", ")
        ),
    ))
}

/// The relative name of `fqdn` inside `zone`.
pub(crate) fn relative_name(
    provider: &str,
    fqdn: &str,
    zone: &str,
) -> Result<String> {
    let fqdn = normalize_name(provider, fqdn)?;
    let zone = normalize_name(provider, zone)?;
    let Some(rr) = fqdn.strip_suffix(&zone) else {
        return Err(fail(
            provider,
            "zone_lookup",
            &zone,
            format!("record name {fqdn} is not inside the zone"),
        ));
    };
    let Some(rr) = rr.strip_suffix('.') else {
        return Err(fail(
            provider,
            "zone_lookup",
            &zone,
            format!("record name {fqdn} is not inside the zone"),
        ));
    };
    if rr.is_empty() {
        return Err(fail(
            provider,
            "zone_lookup",
            &zone,
            format!("record name {fqdn} has an empty relative name"),
        ));
    }
    Ok(rr.to_string())
}

/// Whether `name` is `zone` itself or a name below it, on a label boundary.
pub(crate) fn in_zone(name: &str, zone: &str) -> bool {
    name == zone
        || name
            .strip_suffix(zone)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Builds an error that names the provider, the stage and the zone.
///
/// The message is what an operator sees in the console and in the
/// `acme_failed` event, so it carries the diagnosis (which zone was tried,
/// which candidates exist) and never a credential or a URL with a query
/// string.
pub(crate) fn fail(
    provider: &str,
    stage: &str,
    zone: &str,
    message: impl Display,
) -> Error {
    let zone = if zone.is_empty() {
        "<unresolved>"
    } else {
        zone
    };
    Error::Fail {
        category: provider.to_string(),
        message: format!(
            "dns provider={provider} stage={stage} zone={zone}: {message}"
        ),
    }
}

fn invalid_name(provider: &str, name: &str, reason: &str) -> Error {
    fail(
        provider,
        "parse_record_name",
        "",
        format!("invalid record name '{name}': {reason}"),
    )
}

fn no_zone_error<T>(
    provider: &str,
    fqdn: &str,
    candidates: &[String],
    available: &[(String, T)],
) -> Error {
    let hosted: Vec<&str> =
        available.iter().map(|(zone, _)| zone.as_str()).collect();
    fail(
        provider,
        "zone_lookup",
        "",
        format!(
            "no hosted zone matches {fqdn}; candidates tried: [{}]; zones known to the provider: [{}]. \
             A subdomain delegated to this provider needs its own hosted zone; otherwise grant the \
             credential permission to list zones so the longest match can be selected",
            candidates.join(", "),
            hosted.join(", ")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        DnsRecord, RecordName, in_zone, normalize_name, relative_name,
        select_zone,
    };
    use pretty_assertions::assert_eq;

    fn candidates(name: &str) -> Vec<String> {
        RecordName::parse("test", name)
            .expect("valid name")
            .candidates()
            .to_vec()
    }

    /// The table the DNS-01 bug report is built on: the zone is the
    /// registrable domain, not everything after the first dot.
    #[test]
    fn test_candidate_zones_for_default_hosted_zones() {
        for (fqdn, zone, rr) in [
            (
                "_acme-challenge.example.com",
                "example.com",
                "_acme-challenge",
            ),
            (
                "_acme-challenge.mh.xxx.com",
                "xxx.com",
                "_acme-challenge.mh",
            ),
            (
                "_acme-challenge.api.mh.xxx.com",
                "xxx.com",
                "_acme-challenge.api.mh",
            ),
            (
                "_acme-challenge.example.co.uk",
                "example.co.uk",
                "_acme-challenge",
            ),
            (
                "_acme-challenge.example.com.cn",
                "example.com.cn",
                "_acme-challenge",
            ),
            (
                "_acme-challenge.example.org",
                "example.org",
                "_acme-challenge",
            ),
        ] {
            let record =
                DnsRecord::new("test", fqdn, zone, "v").expect("record");
            assert_eq!(zone, record.zone, "{fqdn}");
            assert_eq!(rr, record.rr, "{fqdn}");
            assert_eq!("TXT", record.record_type, "{fqdn}");
        }
    }

    /// A subdomain delegated to the provider as its own zone wins over the
    /// registrable domain, and the parent is used when it is not delegated.
    #[test]
    fn test_select_zone_prefers_the_longest_hosted_zone() {
        let fqdn = "_acme-challenge.mh.xxx.com";
        let both = [
            ("xxx.com".to_string(), "parent"),
            ("mh.xxx.com".to_string(), "delegated"),
        ];
        assert_eq!(
            ("mh.xxx.com", &"delegated"),
            select_zone("test", fqdn, &both).expect("delegated zone")
        );
        let parent = [("xxx.com".to_string(), "parent")];
        assert_eq!(
            ("xxx.com", &"parent"),
            select_zone("test", fqdn, &parent).expect("parent zone")
        );
        // A label boundary, not a string suffix: ample.com is not a zone of
        // example.com.
        let wrong = [("ample.com".to_string(), "wrong")];
        assert!(select_zone("test", fqdn, &wrong).is_err());
        // A public suffix cannot be a hosted zone.
        let suffix = [("com".to_string(), "suffix")];
        assert!(select_zone("test", fqdn, &suffix).is_err());
        // Duplicate zone names fail closed instead of picking one.
        let duplicate =
            [("xxx.com".to_string(), "a"), ("xxx.com".to_string(), "b")];
        assert!(select_zone("test", fqdn, &duplicate).is_err());
    }

    #[test]
    fn test_candidates_are_longest_first_and_stop_at_the_registrable_domain() {
        assert_eq!(
            vec![
                "api.mh.xxx.com".to_string(),
                "mh.xxx.com".to_string(),
                "xxx.com".to_string(),
            ],
            candidates("_acme-challenge.api.mh.xxx.com")
        );
        assert_eq!(
            vec!["example.co.uk".to_string()],
            candidates("_acme-challenge.example.co.uk")
        );
    }

    /// The private section of the public suffix list is compiled in too:
    /// `github.io` is a public suffix, so the zone is `foo.github.io`.
    #[test]
    fn test_private_public_suffix() {
        assert_eq!(
            vec!["foo.github.io".to_string()],
            candidates("_acme-challenge.foo.github.io")
        );
    }

    #[test]
    fn test_names_are_normalized() {
        assert_eq!(
            "example.com",
            normalize_name("test", "EXAMPLE.com.").expect("valid")
        );
        assert_eq!(
            "_acme-challenge.example.com",
            normalize_name("test", "_acme-challenge.example.com.")
                .expect("valid")
        );
        let record = RecordName::parse("test", "_ACME-Challenge.MH.XXX.com.")
            .expect("valid")
            .record("test", "xxx.com", "v")
            .expect("record");
        assert_eq!("_acme-challenge.mh", record.rr);
        assert_eq!("xxx.com", record.zone);
        assert_eq!("_acme-challenge.mh.xxx.com", record.fqdn);
    }

    #[test]
    fn test_invalid_names_are_rejected() {
        for name in [
            "",
            ".",
            "com",
            "localhost",
            "_acme-challenge.com",
            "_acme-challenge..example.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad name.example.com",
            "*.example.com",
        ] {
            assert!(
                RecordName::parse("test", name).is_err(),
                "{name} should be rejected"
            );
        }
        assert!(normalize_name("test", &"a".repeat(64)).is_err());
    }

    #[test]
    fn test_relative_name_requires_a_label_boundary() {
        assert_eq!(
            "_acme-challenge",
            relative_name("test", "_acme-challenge.example.com", "example.com")
                .expect("relative")
        );
        assert!(
            relative_name("test", "_acme-challenge.example.com", "ample.com")
                .is_err()
        );
        assert!(relative_name("test", "example.com", "example.com").is_err());
    }

    #[test]
    fn test_in_zone_uses_label_boundaries() {
        assert!(in_zone("mh.example.com", "example.com"));
        assert!(in_zone("example.com", "example.com"));
        assert!(!in_zone("badexample.com", "example.com"));
        assert!(!in_zone("example.com", "mh.example.com"));
    }

    /// The probe helper tries the longest candidate first, continues past a
    /// zone the provider does not host, and reports a refusal it could not
    /// answer when nothing matches.
    #[tokio::test]
    async fn test_resolve_zone_probes_longest_first() {
        use super::{RecordName, ZoneProbe, resolve_zone};
        use std::sync::{Arc, Mutex};

        let name = RecordName::parse("test", "_acme-challenge.api.mh.xxx.com")
            .expect("name");
        let tried = Arc::new(Mutex::new(Vec::new()));
        let seen = tried.clone();
        let (record, payload) = resolve_zone("test", &name, "v", |record| {
            let seen = seen.clone();
            async move {
                seen.lock().expect("tried").push(record.zone.clone());
                if record.zone == "xxx.com" {
                    Ok(ZoneProbe::Found("payload"))
                } else {
                    Ok(ZoneProbe::NotHosted)
                }
            }
        })
        .await
        .expect("resolved");
        assert_eq!(
            vec![
                "api.mh.xxx.com".to_string(),
                "mh.xxx.com".to_string(),
                "xxx.com".to_string()
            ],
            tried.lock().expect("tried").clone()
        );
        assert_eq!("xxx.com", record.zone);
        assert_eq!("_acme-challenge.api.mh", record.rr);
        assert_eq!("payload", payload);

        // A refusal that is not "not hosted" is kept for the final error.
        let error = resolve_zone("test", &name, "v", |_record| async {
            Ok(ZoneProbe::<&str>::Unknown("permission denied".to_string()))
        })
        .await
        .expect_err("no zone")
        .to_string();
        assert!(
            error.contains("api.mh.xxx.com, mh.xxx.com, xxx.com"),
            "{error}"
        );
        assert!(error.contains("permission denied"), "{error}");
    }

    /// The error has to say what was tried without leaking a credential.
    #[test]
    fn test_no_zone_error_is_diagnosable() {
        let available = [("example.net".to_string(), "id")];
        let err =
            select_zone("ali", "_acme-challenge.mh.example.com", &available)
                .expect_err("no match")
                .to_string();
        assert!(err.contains("provider=ali"), "{err}");
        assert!(err.contains("stage=zone_lookup"), "{err}");
        assert!(err.contains("_acme-challenge.mh.example.com"), "{err}");
        assert!(err.contains("mh.example.com, example.com"), "{err}");
        assert!(err.contains("example.net"), "{err}");
        assert!(!err.contains("access_key"), "{err}");
    }
}
