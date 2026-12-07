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

use super::dns_zone::{DnsRecord, RecordName, ZoneProbe, fail, resolve_zone};
use super::{AcmeDnsTask, Error, LOG_TARGET, new_dns_http_client};
use async_trait::async_trait;
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::info;
use url::Url;

type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Deserialize, Debug)]
struct ApiResponse<T> {
    success: bool,
    result: T,
    errors: Vec<serde_json::Value>,
}
#[derive(Deserialize, Debug)]
struct Zone {
    id: String,
    name: String,
}
#[derive(Deserialize, Debug)]
struct CreatedRecord {
    id: String,
}

fn new_error(err: impl ToString) -> Error {
    Error::Fail {
        category: "cf".to_string(),
        message: err.to_string(),
    }
}

/// Finds the hosted zone of one candidate by asking Cloudflare for exactly
/// that name. `NotHosted` means the token can see the account's zones and
/// none has this name, so the caller can try the parent candidate; a token
/// scoped to other zones gets `Unknown` instead.
async fn find_zone(
    client: &reqwest::Client,
    endpoint: &str,
    api_token: &str,
    candidate: &str,
) -> Result<ZoneProbe<(String, String)>> {
    let url = format!("{endpoint}/client/v4/zones");

    let response = client
        .get(url)
        .query(&[("name", candidate)])
        .bearer_auth(api_token)
        .send()
        .await
        .map_err(|e| fail("cf", "zone_lookup", candidate, e.without_url()))?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.map_err(|e| {
            fail("cf", "zone_lookup", candidate, e.without_url())
        })?;
        // A token scoped to other zones is refused rather than shown an
        // empty list; the parent may still be in scope.
        if status == reqwest::StatusCode::FORBIDDEN
            || status == reqwest::StatusCode::UNAUTHORIZED
        {
            return Ok(ZoneProbe::Unknown(format!(
                "API Error: {status} - {body}"
            )));
        }
        return Err(fail(
            "cf",
            "zone_lookup",
            candidate,
            format!("API Error: {status} - {body}"),
        ));
    }

    let api_response: ApiResponse<Vec<Zone>> =
        response.json().await.map_err(|e| {
            fail(
                "cf",
                "zone_lookup",
                candidate,
                format!("invalid response: {e}"),
            )
        })?;

    if !api_response.success {
        return Err(fail(
            "cf",
            "zone_lookup",
            candidate,
            format!("API returned failure: {:?}", api_response.errors),
        ));
    }

    Ok(api_response
        .result
        .into_iter()
        .find(|zone| zone.name == candidate)
        .map_or(ZoneProbe::NotHosted, |zone| {
            ZoneProbe::Found((zone.name, zone.id))
        }))
}

async fn add_cf_dns_record(
    client: &reqwest::Client,
    endpoint: &str,
    api_token: &str,
    zone_id: &str,
    record: &DnsRecord,
) -> Result<String> {
    let url = format!("{endpoint}/client/v4/zones/{zone_id}/dns_records");

    // create a txt record
    let body = serde_json::json!({
        "type": record.record_type,
        "name": record.fqdn,
        "content": record.value,
        "ttl": 120
    });

    let response = client
        .post(url)
        .bearer_auth(api_token)
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            fail("cf", "create_record", &record.zone, e.without_url())
        })?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.map_err(|e| {
            fail("cf", "create_record", &record.zone, e.without_url())
        })?;
        return Err(fail(
            "cf",
            "create_record",
            &record.zone,
            format!("API Error: {status} - {body}"),
        ));
    }

    let api_response: ApiResponse<CreatedRecord> =
        response.json().await.map_err(|e| {
            fail(
                "cf",
                "create_record",
                &record.zone,
                format!("invalid response: {e}"),
            )
        })?;

    if !api_response.success {
        return Err(fail(
            "cf",
            "create_record",
            &record.zone,
            format!("API returned failure: {:?}", api_response.errors),
        ));
    }

    Ok(api_response.result.id)
}

async fn delete_cf_dns_record(
    client: &reqwest::Client,
    endpoint: &str,
    api_token: &str,
    zone_id: &str,
    record_id: &str,
) -> Result<()> {
    let url =
        format!("{endpoint}/client/v4/zones/{zone_id}/dns_records/{record_id}");

    let response = client
        .delete(url)
        .bearer_auth(api_token)
        .send()
        .await
        .map_err(|e| fail("cf", "delete_record", "", e.without_url()))?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| fail("cf", "delete_record", "", e.without_url()))?;
        return Err(fail(
            "cf",
            "delete_record",
            "",
            format!("API Error: {status} - {body}"),
        ));
    }

    let api_response: ApiResponse<serde_json::Value> =
        response.json().await.map_err(|e| {
            fail("cf", "delete_record", "", format!("invalid response: {e}"))
        })?;

    if !api_response.success {
        return Err(fail(
            "cf",
            "delete_record",
            "",
            format!("API returned failure: {:?}", api_response.errors),
        ));
    }

    Ok(())
}

pub(crate) struct CfDnsTask {
    /// One client for the task: the calls share its connection pool.
    client: reqwest::Client,
    endpoint: String,
    api_token: String,
    zone: Mutex<String>,
    record: Mutex<String>,
}

impl CfDnsTask {
    pub fn new(url: &str) -> Result<Self> {
        let info = Url::parse(url).map_err(new_error)?;
        let endpoint = info.origin().ascii_serialization();
        let mut token = "".to_string();
        for (k, v) in info.query_pairs() {
            if k == "token" {
                token = v.to_string();
            }
        }
        if token.is_empty() {
            return Err(new_error("token is required"));
        }
        Ok(Self {
            client: new_dns_http_client()?,
            endpoint,
            api_token: token,
            zone: Mutex::new(String::new()),
            record: Mutex::new(String::new()),
        })
    }
}

#[async_trait]
impl AcmeDnsTask for CfDnsTask {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()> {
        let name = RecordName::parse("cf", domain)?;
        let (record, zone_id) =
            resolve_zone("cf", &name, value, |record| async move {
                find_zone(
                    &self.client,
                    &self.endpoint,
                    &self.api_token,
                    &record.zone,
                )
                .await
                .map(|probe| match probe {
                    ZoneProbe::Found((_, id)) => ZoneProbe::Found(id),
                    ZoneProbe::NotHosted => ZoneProbe::NotHosted,
                    ZoneProbe::Unknown(reason) => ZoneProbe::Unknown(reason),
                })
            })
            .await?;
        let record_id = add_cf_dns_record(
            &self.client,
            &self.endpoint,
            &self.api_token,
            &zone_id,
            &record,
        )
        .await?;
        info!(
            target: LOG_TARGET,
            provider = "cf",
            fqdn = record.fqdn,
            zone = record.zone,
            rr = record.rr,
            "dns txt record added"
        );
        let mut zone = self.zone.lock().await;
        *zone = zone_id;
        let mut record_guard = self.record.lock().await;
        *record_guard = record_id;
        Ok(())
    }

    async fn done(&self) -> Result<()> {
        let mut zone = self.zone.lock().await;
        let mut record = self.record.lock().await;
        if record.is_empty() {
            return Ok(());
        }
        delete_cf_dns_record(
            &self.client,
            &self.endpoint,
            &self.api_token,
            &zone,
            &record,
        )
        .await?;
        *zone = String::new();
        *record = String::new();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AcmeDnsTask, CfDnsTask};
    use crate::test_server::{Request, Server};
    use pretty_assertions::assert_eq;

    fn task(url: &str) -> CfDnsTask {
        let mut task = CfDnsTask::new(url).expect("task");
        task.client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        task
    }

    fn zone_body(name: &str) -> String {
        format!(
            r#"{{"success":true,"result":[{{"id":"zone-{name}","name":"{name}"}}],"errors":[]}}"#
        )
    }

    fn refused(url: &str) -> String {
        match CfDnsTask::new(url) {
            Err(err) => err.to_string(),
            Ok(_) => panic!("{url} was accepted"),
        }
    }

    #[test]
    fn test_cf_dns_url() {
        let bad = refused("not a url");
        assert_eq!(true, bad.contains("category: cf"), "{bad}");
        let missing = refused("https://api.cloudflare.com/client/v4");
        assert_eq!(true, missing.contains("token is required"), "{missing}");
        let empty = refused("https://api.cloudflare.com/client/v4?token=");
        assert_eq!(true, empty.contains("token is required"), "{empty}");

        let task =
            task("https://api.cloudflare.com/client/v4?token=abc%2B&x=1");
        assert_eq!("https://api.cloudflare.com", task.endpoint);
        assert_eq!("abc+", task.api_token);
    }

    /// A delegated zone is found by its own name and the record is created
    /// there with the full name Cloudflare expects.
    #[tokio::test]
    async fn test_add_uses_a_delegated_zone() {
        let server = Server::start(|request: &Request| {
            if request.method == "GET" {
                assert_eq!("/client/v4/zones", request.path);
                assert_eq!("mh.xxx.com", request.query("name"));
                (200, zone_body("mh.xxx.com"))
            } else if request.method == "POST" {
                assert_eq!(
                    "/client/v4/zones/zone-mh.xxx.com/dns_records",
                    request.path
                );
                let body = request.json();
                assert_eq!("TXT", body["type"]);
                assert_eq!("_acme-challenge.mh.xxx.com", body["name"]);
                assert_eq!("v1", body["content"]);
                (
                    200,
                    r#"{"success":true,"result":{"id":"record-1"},"errors":[]}"#
                        .to_string(),
                )
            } else if request.method == "DELETE" {
                (
                    200,
                    r#"{"success":true,"result":{},"errors":[]}"#.to_string(),
                )
            } else {
                panic!("unexpected method {}", request.method)
            }
        })
        .await;
        let url = server.url("token=abc");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.mh.xxx.com", "v1")
            .await
            .expect("add");
        task.done().await.expect("done");
        let calls = server.take();
        assert_eq!(3, calls.len());
        assert_eq!("DELETE", calls[2].method);
        assert_eq!(
            "/client/v4/zones/zone-mh.xxx.com/dns_records/record-1",
            calls[2].path
        );
    }

    /// When only the parent is hosted, the longest candidate is an empty
    /// result and the parent is used.
    #[tokio::test]
    async fn test_add_falls_back_to_the_parent_zone() {
        let server =
            Server::start(|request: &Request| match request.method.as_str() {
                "GET" => match request.query("name").as_str() {
                    "mh.xxx.com" => (
                        200,
                        r#"{"success":true,"result":[],"errors":[]}"#
                            .to_string(),
                    ),
                    "xxx.com" => (200, zone_body("xxx.com")),
                    other => panic!("unexpected zone {other}"),
                },
                "POST" => {
                    assert_eq!(
                        "/client/v4/zones/zone-xxx.com/dns_records",
                        request.path
                    );
                    let body = request.json();
                    assert_eq!("_acme-challenge.mh.xxx.com", body["name"]);
                    (
                    200,
                    r#"{"success":true,"result":{"id":"record-2"},"errors":[]}"#
                        .to_string(),
                )
                },
                "DELETE" => (
                    200,
                    r#"{"success":true,"result":{},"errors":[]}"#.to_string(),
                ),
                method => panic!("unexpected method {method}"),
            })
            .await;
        let url = server.url("token=abc");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.mh.xxx.com", "v2")
            .await
            .expect("add");
        let calls = server.take();
        assert_eq!(3, calls.len());
        assert_eq!("mh.xxx.com", calls[0].query("name"));
        assert_eq!("xxx.com", calls[1].query("name"));
        assert_eq!("/client/v4/zones/zone-xxx.com/dns_records", calls[2].path);
        task.done().await.expect("done");
    }

    /// A Cloudflare refusal is not mistaken for a missing zone.
    #[tokio::test]
    async fn test_zone_lookup_errors_are_reported() {
        let server = Server::start(|_: &Request| {
            (
                403,
                r#"{"success":false,"result":null,"errors":[{"code":9109,"message":"Invalid access token"}]}"#
                    .to_string(),
            )
        })
        .await;
        let url = server.url("token=abc");
        let task = task(&url);
        let error = task
            .add_txt_record("_acme-challenge.mh.xxx.com", "v3")
            .await
            .expect_err("forbidden")
            .to_string();
        assert!(error.contains("provider=cf"), "{error}");
        assert!(error.contains("stage=zone_lookup"), "{error}");
        assert!(error.contains("mh.xxx.com, xxx.com"), "{error}");
        assert!(error.contains("9109"), "{error}");
        // A scoped token is refused for both candidates before the order
        // gives up, so the parent zone gets its chance too.
        assert_eq!(2, server.take().len());
    }

    /// Nothing is asked of Cloudflare until a record has been added.
    #[tokio::test]
    async fn test_cf_dns_stops_before_a_request() {
        let task = task("https://api.cloudflare.com?token=abc");
        task.done().await.expect("done with no record");
        let error = task
            .add_txt_record("nodot", "v")
            .await
            .expect_err("invalid name")
            .to_string();
        assert!(error.contains("invalid record name"), "{error}");
    }
}
