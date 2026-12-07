//! Hurricane Electric DNS management forms, following the acme.sh dns_he provider.

use super::dns_zone::{
    DnsRecord, RecordName, fail, normalize_name, select_zone,
};
use super::{AcmeDnsTask, Result, dns_http_client_builder};
use async_trait::async_trait;
use pingap_config::{HE_SERVICE_URL, parse_he_service_url};
use regex::Regex;
use std::sync::LazyLock;
use tokio::sync::Mutex;
use url::form_urlencoded;

const PROVIDER: &str = "he";

// Match the specific elements exposed by the DNS management forms. Read
// attributes independently of their order and keep each record on its own row.
static TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<table\b([^>]*)>").expect("table pattern")
});
static TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<[a-z][a-z0-9]*\b([^>]*)>").expect("tag pattern")
});
static ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\s([a-z][a-z0-9_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
        .expect("attribute pattern")
});
static ZONE_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:[?&]|&amp;)hosted_dns_zoneid=([0-9]+)(?:[&'\x22]|$)")
        .expect("zone ID pattern")
});
static ROW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<tr\b([^>]*)>").expect("row pattern"));
static CELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<td\b([^>]*)>(.*?)</td\s*>").expect("cell pattern")
});
static STATUS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<div\b([^>]*)>([^<]*)</div\s*>").expect("status pattern")
});

fn attribute<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    ATTR.captures_iter(attrs)
        .find(|capture| capture[1].eq_ignore_ascii_case(name))
        .and_then(|capture| capture.get(2).or_else(|| capture.get(3)))
        .map(|value| value.as_str())
}

fn hosted_zones(page: &str) -> Result<Vec<(String, String)>> {
    let table = TABLE
        .captures_iter(page)
        .find(|capture| attribute(&capture[1], "id") == Some("domains_table"))
        .and_then(|capture| capture.get(0))
        .ok_or_else(|| fail(PROVIDER, "zone_lookup", "", "could not read the hosted zones; check the dns.he.net account and whether the DNS management page has changed"))?;
    let table = page[table.end()..]
        .split("</table")
        .next()
        .unwrap_or_default();
    TAG.captures_iter(table)
        .filter_map(|tag| {
            let attrs = tag.get(1)?.as_str();
            let name = attribute(attrs, "name")?;
            let action = attribute(attrs, "onclick")
                .or_else(|| attribute(attrs, "href"))?;
            let id = ZONE_ID.captures(action)?.get(1)?.as_str();
            Some(
                normalize_name(PROVIDER, name)
                    .map(|name| (name, id.to_string())),
            )
        })
        .collect()
}

fn operation_status(page: &str) -> Option<&str> {
    STATUS
        .captures_iter(page)
        .find(|capture| attribute(&capture[1], "id") == Some("dns_status"))
        .and_then(|capture| capture.get(2))
        .map(|value| value.as_str().trim())
}

fn unquote_txt(value: &str) -> &str {
    let value = value.trim();
    for quote in ["\"", "&quot;", "&#34;", "&#x22;"] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|v| v.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

fn find_record_ids<'a>(
    page: &'a str,
    record: &DnsRecord,
) -> Result<Vec<&'a str>> {
    let mut dns_rows = ROW
        .captures_iter(page)
        .filter(|row| {
            attribute(&row[1], "class").is_some_and(|classes| {
                classes
                    .split_ascii_whitespace()
                    .any(|class| class == "dns_tr")
            })
        })
        .peekable();
    let error = |message| fail(PROVIDER, "find_record", &record.zone, message);
    if dns_rows.peek().is_none() {
        return Err(error("could not read the zone's record list"));
    }

    let mut found = Vec::new();
    for row in dns_rows {
        let start = row.get(0).expect("row tag").end();
        let cells = page[start..].split("</tr").next().unwrap_or_default();
        let mut name_matches = false;
        let mut txt_type = false;
        let mut value_matches = false;
        for cell in CELL.captures_iter(cells) {
            let text = cell[2].trim();
            name_matches |= text
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&record.fqdn);
            txt_type |= text.eq_ignore_ascii_case("TXT")
                || TAG.captures_iter(text).any(|tag| {
                    ["data", "alt"].iter().any(|key| {
                        attribute(&tag[1], key).is_some_and(|kind| {
                            kind.eq_ignore_ascii_case("TXT")
                        })
                    })
                });
            value_matches |= unquote_txt(text) == record.value
                || attribute(&cell[1], "data")
                    .is_some_and(|value| unquote_txt(value) == record.value);
        }
        if name_matches && txt_type && value_matches {
            let attrs = row.get(1).expect("row attributes").as_str();
            let id = attribute(attrs, "id")
                .filter(|id| {
                    !id.is_empty()
                        && id.bytes().all(|byte| byte.is_ascii_digit())
                })
                .ok_or_else(|| {
                    error("matching TXT record has no valid record ID")
                })?;
            found.push(id);
        }
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

pub(crate) struct HeDnsTask {
    client: reqwest::Client,
    endpoint: String,
    username: String,
    password: String,
    record: Mutex<Option<(String, DnsRecord)>>,
}

impl HeDnsTask {
    pub(crate) fn new(url: &str) -> Result<Self> {
        Self::with_credential_env(url, |name| std::env::var(name).ok())
    }

    fn with_credential_env(
        url: &str,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let (username, password) = parse_he_service_url(url)
            .map_err(|error| fail(PROVIDER, "configure", "", error))?;
        let resolve_credential = |value: String| {
            if let Some(name) = value.strip_prefix("$ENV:") {
                return env(name).filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| fail(PROVIDER, "configure", "", "a Hurricane Electric credential environment variable is missing or empty"));
            }
            Ok(value)
        };
        let username = resolve_credential(username)?;
        let password = resolve_credential(password)?;
        Ok(Self {
            client: dns_http_client_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|error| {
                    fail(PROVIDER, "configure", "", error.without_url())
                })?,
            endpoint: HE_SERVICE_URL.to_string(),
            username,
            password,
            record: Mutex::new(None),
        })
    }

    async fn list_records(&self, zone_id: &str, zone: &str) -> Result<String> {
        self.post(
            "find_record",
            zone,
            &[
                ("hosted_dns_zoneid", zone_id),
                ("menu", "edit_zone"),
                ("hosted_dns_editzone", ""),
            ],
        )
        .await
    }

    async fn post(
        &self,
        stage: &str,
        zone: &str,
        fields: &[(&str, &str)],
    ) -> Result<String> {
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair("email", &self.username)
            .append_pair("pass", &self.password)
            .extend_pairs(fields.iter().copied())
            .finish();
        let response = self
            .client
            .post(&self.endpoint)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .map_err(|error| {
                fail(PROVIDER, stage, zone, error.without_url())
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(fail(
                PROVIDER,
                stage,
                zone,
                format!("HTTP {status} returned by dns.he.net"),
            ));
        }
        let page = response.text().await.map_err(|error| {
            fail(PROVIDER, stage, zone, error.without_url())
        })?;
        // HE commonly wraps its login error in an HTML element.
        if page.trim().eq_ignore_ascii_case("Incorrect")
            || page.split('<').any(|element| {
                element.split_once('>').is_some_and(|(_, text)| {
                    text.trim().eq_ignore_ascii_case("Incorrect")
                })
            })
        {
            return Err(fail(
                PROVIDER,
                stage,
                zone,
                "dns.he.net rejected the username or password",
            ));
        }
        Ok(page)
    }
}

#[async_trait]
impl AcmeDnsTask for HeDnsTask {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()> {
        let name = RecordName::parse(PROVIDER, domain)?;
        let zones = hosted_zones(&self.post("zone_lookup", "", &[]).await?)?;
        let (zone, zone_id) = select_zone(PROVIDER, name.fqdn(), &zones)?;
        let record = name.record(PROVIDER, zone, value)?;

        // The server may apply a write even if the request times out. Keep
        // enough information for the order's cleanup to look up the exact TXT.
        *self.record.lock().await = Some((zone_id.clone(), record.clone()));
        let creation = self
            .post(
                "create_record",
                zone,
                &[
                    ("account", ""),
                    ("menu", "edit_zone"),
                    ("Type", &record.record_type),
                    ("hosted_dns_zoneid", zone_id),
                    ("hosted_dns_recordid", ""),
                    ("hosted_dns_editzone", "1"),
                    ("Priority", ""),
                    ("Name", &record.fqdn),
                    ("Content", &record.value),
                    ("TTL", "300"),
                    ("hosted_dns_editrecord", "Submit"),
                ],
            )
            .await;
        let error = match creation {
            Ok(page)
                if operation_status(&page).is_some_and(|status| {
                    status.starts_with("Successfully added new record")
                }) || matches!(find_record_ids(&page, &record), Ok(ids) if !ids.is_empty()) =>
            {
                return Ok(());
            },
            Ok(_) => fail(
                PROVIDER,
                "create_record",
                zone,
                "dns.he.net did not confirm TXT record creation",
            ),
            Err(error) => error,
        };

        // HE may reject an existing record or report a transport failure
        // after writing it. Confirm the exact TXT in a fresh zone listing.
        if let Ok(page) = self.list_records(zone_id, zone).await
            && matches!(find_record_ids(&page, &record), Ok(ids) if !ids.is_empty())
        {
            return Ok(());
        }
        Err(error)
    }

    async fn done(&self) -> Result<()> {
        let mut pending = self.record.lock().await;
        let Some((zone_id, record)) = pending.as_ref() else {
            return Ok(());
        };
        let page = self.list_records(zone_id, &record.zone).await?;
        for id in find_record_ids(&page, record)? {
            let page = self
                .post(
                    "delete_record",
                    &record.zone,
                    &[
                        ("menu", "edit_zone"),
                        ("hosted_dns_zoneid", zone_id),
                        ("hosted_dns_recordid", id),
                        ("hosted_dns_editzone", "1"),
                        ("hosted_dns_delrecord", "1"),
                        ("hosted_dns_delconfirm", "delete"),
                    ],
                )
                .await?;
            // Match HE's deletion message as used by acme.sh and allow a
            // suffix if the page adds record details to the confirmation.
            if !operation_status(&page).is_some_and(|status| {
                status.starts_with("Successfully removed record.")
            }) {
                return Err(fail(
                    PROVIDER,
                    "delete_record",
                    &record.zone,
                    "dns.he.net did not confirm TXT record removal",
                ));
            }
        }
        *pending = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_server::{Request, Server};

    const ZONES: &str = r#"
        <table id="layout"><tr><td>
        <table id="domains_table"><tr><td>
        <img alt="edit" name="example.com" onclick="location.href='/?hosted_dns_zoneid=100&amp;menu=edit_zone'">
        <img alt='edit' onclick="location.href='/?menu=edit_zone&amp;hosted_dns_zoneid=200'" name='API.Example.com.'>
        </td></tr></table>
        </td></tr></table>
    "#;
    const RECORDS: &str = r#"
        <table><tr><td><table>
        <tr class="dns_tr" id="101"><td>_acme-challenge.api.example.com</td><td><img data="TXT"></td><td data="&quot;apex-token&quot;"></td></tr>
        <tr id='102' class='dns_tr'><td>_acme-challenge.api.example.com.</td><td><img alt='TXT'></td><td data='wildcard-token'></td></tr>
        <tr class="dns_tr" id="103"><td>_acme-challenge.other.api.example.com</td><td>TXT</td><td>wildcard-token</td></tr>
        <tr class="dns_tr" id="104"><td>_acme-challenge.api.example.com</td><td>CNAME</td><td>wildcard-token</td></tr>
        </table></td></tr></table>
    "#;

    fn task(server: &Server) -> HeDnsTask {
        let mut task = HeDnsTask::new(
            "https://dns.he.net?username=user%2Btest%40example.com&password=p%26%2B%3D",
        ).expect("HE task");
        task.endpoint = server.url("");
        task.client = dns_http_client_builder()
            .no_proxy()
            .build()
            .expect("test client");
        task
    }

    #[tokio::test]
    async fn delegated_zone_and_exact_txt_cleanup() {
        let server = Server::start(|request: &Request| {
            assert_eq!(request.method, "POST");
            assert_eq!(request.path, "/");
            assert!(request.query.is_empty());
            let form: std::collections::HashMap<_, _> =
                form_urlencoded::parse(request.body.as_bytes()).collect();
            assert_eq!(form["email"], "user+test@example.com");
            assert_eq!(form["pass"], "p&+=");
            if !form.contains_key("menu") {
                return (200, ZONES.to_string());
            }
            assert_eq!(form["hosted_dns_zoneid"], "200");
            if form.contains_key("hosted_dns_delrecord") {
                assert_eq!(form["hosted_dns_delconfirm"], "delete");
                return (200, r#"<div id="dns_status">Successfully removed record.</div>"#.to_string());
            }
            if form.contains_key("hosted_dns_editrecord") {
                assert_eq!(form["Type"], "TXT");
                assert_eq!(form["Name"], "_acme-challenge.api.example.com");
                assert_eq!(form["TTL"], "300");
                assert_eq!(form["hosted_dns_recordid"], "");
                return (200, r#"<div id="dns_status">Successfully added new record.</div>"#.to_string());
            }
            (200, RECORDS.to_string())
        }).await;

        let apex = task(&server);
        let wildcard = task(&server);
        let name = "_acme-challenge.api.example.com";
        apex.add_txt_record(name, "apex-token").await.expect("apex");
        wildcard
            .add_txt_record(name, "wildcard-token")
            .await
            .expect("wildcard");
        apex.done().await.expect("remove apex");
        wildcard.done().await.expect("remove wildcard");
        wildcard.done().await.expect("idempotent cleanup");
        let deleted: Vec<_> = server
            .take()
            .iter()
            .filter(|request| request.body.contains("hosted_dns_delrecord=1"))
            .map(|request| {
                form_urlencoded::parse(request.body.as_bytes())
                    .find(|(key, _)| key == "hosted_dns_recordid")
                    .expect("delete record ID")
                    .1
                    .into_owned()
            })
            .collect();
        assert_eq!(deleted, ["101", "102"]);
    }

    #[tokio::test]
    async fn rejected_duplicate_is_reused_and_all_exact_copies_are_removed() {
        let copies = RECORDS.replace("id='102'", "id='105'");
        let records = format!("{RECORDS}{copies}");
        let server = Server::start(move |request| {
            let form: std::collections::HashMap<_, _> =
                form_urlencoded::parse(request.body.as_bytes()).collect();
            if form.contains_key("hosted_dns_editrecord") {
                return (409, "Record already exists".into());
            }
            if form.contains_key("hosted_dns_delrecord") {
                return (200, r#"<div id="dns_status"> Successfully removed record. Zone saved. </div>"#.into());
            }
            if form.contains_key("menu") {
                return (200, records.clone());
            }
            (200, ZONES.into())
        }).await;

        let task = task(&server);
        task.add_txt_record(
            "_acme-challenge.api.example.com",
            "wildcard-token",
        )
        .await
        .expect("reuse the existing TXT record after the create is rejected");
        task.done().await.expect("clean up every matching copy");
        task.done().await.expect("cleanup can be called again");

        let requests = server.take();
        assert_eq!(requests.len(), 6);
        let removed: Vec<_> = requests
            .iter()
            .filter_map(|request| {
                let form: std::collections::HashMap<_, _> =
                    form_urlencoded::parse(request.body.as_bytes()).collect();
                form.get("hosted_dns_delrecord")?;
                Some(form["hosted_dns_recordid"].to_string())
            })
            .collect();
        assert_eq!(removed, ["102", "105"]);
    }

    #[test]
    fn rejects_missing_or_empty_credential_environment_values() {
        for url in [
            "https://dns.he.net?username=$ENV:HE_Username&password=password",
            "https://dns.he.net?username=username&password=$ENV:HE_Password",
        ] {
            for value in [None, Some(""), Some("  ")] {
                let Err(error) = HeDnsTask::with_credential_env(url, |_| {
                    value.map(str::to_owned)
                }) else {
                    panic!("expected invalid environment credential");
                };
                assert!(
                    error
                        .to_string()
                        .contains("environment variable is missing or empty")
                );
            }
        }
    }

    #[tokio::test]
    async fn rejected_login_is_reported_without_credentials() {
        let server = Server::start(|_| (200, "<b>Incorrect</b>".into())).await;
        let task = task(&server);
        let error = task
            .add_txt_record("_acme-challenge.example.com", "token")
            .await
            .expect_err("invalid login")
            .to_string();
        assert!(
            error.contains("rejected the username or password"),
            "{error}"
        );
        assert!(!error.contains("p&+="), "{error}");
        assert!(!error.contains("user+test"), "{error}");
        task.done().await.expect("cleanup after failed login");
        assert_eq!(server.take().len(), 1);
    }
}
