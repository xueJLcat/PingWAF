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
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderName};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::str::FromStr;
use tokio::sync::Mutex;
use tracing::{info, warn};
use url::Url;

type Result<T, E = Error> = std::result::Result<T, E>;

fn new_error(err: impl ToString) -> Error {
    Error::Fail {
        category: "huawei".to_string(),
        message: err.to_string(),
    }
}

#[derive(Deserialize, Debug)]
struct Zone {
    id: String,
    name: String,
}
#[derive(Deserialize, Debug)]
struct ZonesResponse {
    #[serde(default)]
    zones: Vec<Zone>,
}
#[derive(Deserialize, Debug)]
struct Recordset {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    records: Vec<String>,
    /// Kept so a merge or a cleanup does not reset the operator's TTL.
    #[serde(default)]
    ttl: Option<i64>,
}
#[derive(Deserialize, Debug)]
struct RecordsetsResponse {
    #[serde(default)]
    recordsets: Vec<Recordset>,
}

/// A Huawei Cloud DNS request that failed, with the HTTP status when the
/// service answered one so a deleted recordset can be told from a failure.
struct ApiError {
    status: Option<u16>,
    message: String,
}

impl ApiError {
    fn new(message: impl ToString) -> Self {
        Self {
            status: None,
            message: message.to_string(),
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

struct HuaweiAuthParams {
    host: String,
    endpoint: String,
    access_key_id: String,
    access_key_secret: String,
}

/// One signed request to the Huawei Cloud DNS API (SDK-HMAC-SHA256).
///
/// `sign_uri` is the path as it goes into the canonical request; Huawei
/// signs collection paths with a trailing slash (`/v2/zones/`) while the
/// request itself goes without, and a single resource (`.../recordsets/<id>`)
/// is signed as requested.
async fn huawei_cloud_api_request(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    method: reqwest::Method,
    uri: &str,
    sign_uri: &str,
    query: &str,
    payload_str: &str,
) -> std::result::Result<String, ApiError> {
    let host = params.host.as_str();
    let timestamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let with_body =
        method == reqwest::Method::POST || method == reqwest::Method::PUT;
    let content_type = "application/json";
    let mut headers_to_sign = BTreeMap::new();
    headers_to_sign.insert("host", host);
    headers_to_sign.insert("x-sdk-date", &timestamp);
    if with_body {
        headers_to_sign.insert("content-type", content_type);
    }
    let canonical_headers = headers_to_sign
        .iter()
        .map(|(k, v)| format!("{}:{}\n", k, v.trim()))
        .collect::<String>();
    let signed_headers = headers_to_sign
        .keys()
        .copied()
        .collect::<Vec<&str>>()
        .join(";");
    let hashed_payload = sha256_hex(payload_str.as_bytes());
    let canonical_request = format!(
        "{}\n{sign_uri}\n{query}\n{canonical_headers}\n{signed_headers}\n{hashed_payload}",
        method.as_str()
    );
    let algorithm = "SDK-HMAC-SHA256";
    let string_to_sign = format!(
        "{algorithm}\n{timestamp}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let mut mac =
        Hmac::<Sha256>::new_from_slice(params.access_key_secret.as_bytes())
            .map_err(|e| ApiError::new(format!("invalid HMAC key: {e}")))?;
    mac.update(string_to_sign.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());
    let authorization = format!(
        "{algorithm} Access={}, SignedHeaders={signed_headers}, Signature={signature}",
        params.access_key_id
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        HOST,
        host.parse()
            .map_err(|e| ApiError::new(format!("invalid host: {e}")))?,
    );
    headers.insert(
        "X-Sdk-Date",
        timestamp
            .parse()
            .map_err(|e| ApiError::new(format!("invalid date: {e}")))?,
    );
    headers.insert(
        HeaderName::from_str("Authorization")
            .map_err(|e| ApiError::new(format!("invalid header: {e}")))?,
        authorization.parse().map_err(|e| {
            ApiError::new(format!("invalid authorization: {e}"))
        })?,
    );
    if with_body {
        headers.insert(
            CONTENT_TYPE,
            content_type.parse().map_err(|e| {
                ApiError::new(format!("invalid content type: {e}"))
            })?,
        );
    }
    let mut full_url = format!("{}{uri}", params.endpoint);
    if !query.is_empty() {
        full_url.push('?');
        full_url.push_str(query);
    }
    let response = client
        .request(method, &full_url)
        .headers(headers)
        .body(payload_str.to_string())
        .send()
        .await
        .map_err(|e| ApiError::new(e.without_url()))?;
    let status = response.status();
    let body = response.text().await.map_err(ApiError::new)?;
    if status.is_success() {
        Ok(body)
    } else {
        Err(ApiError {
            status: Some(status.as_u16()),
            message: format!("API Error: {status} - {body}"),
        })
    }
}

/// Finds the hosted zone of one candidate by exact name. `NotHosted` means
/// the account does not host it, so the caller can try the parent candidate;
/// a credential scoped to another zone gets `Unknown` instead.
async fn find_zone(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    candidate: &str,
) -> Result<ZoneProbe<(String, String)>> {
    let body = match huawei_cloud_api_request(
        client,
        params,
        reqwest::Method::GET,
        "/v2/zones",
        "/v2/zones/",
        &format!("name={candidate}"),
        "",
    )
    .await
    {
        Ok(body) => body,
        // A resource-scoped IAM policy refuses the longer candidate without
        // saying whether the zone exists; the parent may still be in scope.
        Err(e) if e.status == Some(403) => {
            return Ok(ZoneProbe::Unknown(e.message));
        },
        Err(e) => {
            return Err(fail("huawei", "zone_lookup", candidate, e.message));
        },
    };
    let resp: ZonesResponse = serde_json::from_str(&body).map_err(|e| {
        fail(
            "huawei",
            "zone_lookup",
            candidate,
            format!("invalid response: {e}"),
        )
    })?;
    Ok(resp
        .zones
        .into_iter()
        .find(|z| z.name == format!("{candidate}."))
        .map_or(ZoneProbe::NotHosted, |z| {
            ZoneProbe::Found((z.name.trim_end_matches('.').to_string(), z.id))
        }))
}

async fn list_txt_recordsets(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    zone_id: &str,
    zone: &str,
    fqdn: &str,
) -> Result<Vec<Recordset>> {
    let body = huawei_cloud_api_request(
        client,
        params,
        reqwest::Method::GET,
        &format!("/v2/zones/{zone_id}/recordsets"),
        &format!("/v2/zones/{zone_id}/recordsets/"),
        &format!("name={fqdn}.&type=TXT"),
        "",
    )
    .await
    .map_err(|e| fail("huawei", "list_records", zone, e.message))?;
    let resp: RecordsetsResponse =
        serde_json::from_str(&body).map_err(|e| {
            fail(
                "huawei",
                "list_records",
                zone,
                format!("invalid response: {e}"),
            )
        })?;
    Ok(resp.recordsets)
}

async fn show_recordset(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    zone_id: &str,
    zone: &str,
    recordset_id: &str,
) -> Result<Option<Recordset>> {
    let uri = format!("/v2/zones/{zone_id}/recordsets/{recordset_id}");
    match huawei_cloud_api_request(
        client,
        params,
        reqwest::Method::GET,
        &uri,
        &uri,
        "",
        "",
    )
    .await
    {
        Ok(body) => {
            let recordset: Recordset =
                serde_json::from_str(&body).map_err(|e| {
                    fail(
                        "huawei",
                        "show_record",
                        zone,
                        format!("invalid response: {e}"),
                    )
                })?;
            Ok(Some(recordset))
        },
        // Already removed (a previous cleanup, or an operator): nothing to do.
        Err(e) if e.status == Some(404) => Ok(None),
        Err(e) => Err(fail("huawei", "show_record", zone, e.message)),
    }
}

/// The identity of one TXT recordset: the zone it lives in, its id, and the
/// full record name (the API needs all three).
struct RecordsetRef<'a> {
    zone_id: &'a str,
    zone: &'a str,
    id: &'a str,
    fqdn: &'a str,
}

async fn put_recordset(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    target: &RecordsetRef<'_>,
    ttl: i64,
    records: &[String],
) -> Result<()> {
    let uri = format!("/v2/zones/{}/recordsets/{}", target.zone_id, target.id);
    let payload = json!({
        "name": format!("{}.", target.fqdn),
        "type": "TXT",
        "ttl": ttl,
        "records": records,
    });
    huawei_cloud_api_request(
        client,
        params,
        reqwest::Method::PUT,
        &uri,
        &uri,
        "",
        &payload.to_string(),
    )
    .await
    .map_err(|e| fail("huawei", "update_record", target.zone, e.message))?;
    Ok(())
}

async fn create_recordset(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    zone_id: &str,
    record: &DnsRecord,
) -> std::result::Result<String, ApiError> {
    let payload = json!({
        "name": format!("{}.", record.fqdn),
        "type": record.record_type.clone(),
        "ttl": 300,
        "records": [format!("\"{}\"", record.value)],
    });
    let body = huawei_cloud_api_request(
        client,
        params,
        reqwest::Method::POST,
        &format!("/v2/zones/{zone_id}/recordsets"),
        &format!("/v2/zones/{zone_id}/recordsets/"),
        "",
        &payload.to_string(),
    )
    .await?;
    let resp: Recordset = serde_json::from_str(&body)
        .map_err(|e| ApiError::new(format!("invalid response: {e}")))?;
    Ok(resp.id)
}

async fn delete_recordset(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    zone_id: &str,
    zone: &str,
    recordset_id: &str,
) -> Result<()> {
    let uri = format!("/v2/zones/{zone_id}/recordsets/{recordset_id}");
    match huawei_cloud_api_request(
        client,
        params,
        reqwest::Method::DELETE,
        &uri,
        &uri,
        "",
        "",
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.status == Some(404) => Ok(()),
        Err(e) => Err(fail("huawei", "delete_record", zone, e.message)),
    }
}

/// Adds `record.value` to the TXT recordset of `record.fqdn`, creating it
/// when it does not exist yet.
///
/// Huawei keeps one recordset per name and type, with every value inside it,
/// so a second challenge for the same name (the apex and its wildcard share
/// `_acme-challenge`) cannot create another recordset: it has to be merged.
/// The recordset id is returned so cleanup removes exactly this value.
///
/// The merge is a read-modify-write, so another issuer replacing the set
/// between the read and the write would drop this value. Each attempt
/// re-reads and verifies its value is present; a create that loses the race
/// (409) goes back to the merge path.
async fn add_txt_recordset(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    zone_id: &str,
    record: &DnsRecord,
) -> Result<String> {
    let quoted = format!("\"{}\"", record.value);
    for attempt in 0..3 {
        let existing = list_txt_recordsets(
            client,
            params,
            zone_id,
            &record.zone,
            &record.fqdn,
        )
        .await?
        .into_iter()
        .find(|set| set.name == format!("{}.", record.fqdn));
        let Some(mut set) = existing else {
            match create_recordset(client, params, zone_id, record).await {
                Ok(id) => return Ok(id),
                Err(e) if e.status == Some(409) => {
                    warn!(
                        target: LOG_TARGET,
                        domain = record.fqdn,
                        attempt,
                        "the dns txt recordset was created concurrently, merging instead"
                    );
                    continue;
                },
                Err(e) => {
                    return Err(fail(
                        "huawei",
                        "create_record",
                        &record.zone,
                        e.message,
                    ));
                },
            }
        };
        if set.records.iter().any(|value| value == &quoted) {
            // A record an interrupted order left behind: it is what the CA is
            // to find, so it is taken over and removed when this order is
            // done.
            info!(
                target: LOG_TARGET,
                domain = record.fqdn,
                recordset_id = set.id,
                "the dns txt record is there already, taking it over"
            );
            return Ok(set.id);
        }
        set.records.push(quoted.clone());
        put_recordset(
            client,
            params,
            &RecordsetRef {
                zone_id,
                zone: &record.zone,
                id: &set.id,
                fqdn: &record.fqdn,
            },
            set.ttl.unwrap_or(300),
            &set.records,
        )
        .await?;
        let confirmed = list_txt_recordsets(
            client,
            params,
            zone_id,
            &record.zone,
            &record.fqdn,
        )
        .await?
        .into_iter()
        .find(|item| item.name == format!("{}.", record.fqdn))
        .is_some_and(|item| item.records.iter().any(|value| value == &quoted));
        if confirmed {
            return Ok(set.id);
        }
        warn!(
            target: LOG_TARGET,
            domain = record.fqdn,
            attempt,
            "the dns txt value was replaced by a concurrent update, retrying"
        );
    }
    Err(fail(
        "huawei",
        "update_record",
        &record.zone,
        format!(
            "could not merge the TXT value of {} after 3 attempts",
            record.fqdn
        ),
    ))
}

#[derive(Default)]
struct TxtRecordInfo {
    zone_id: String,
    zone: String,
    record_id: String,
    /// The quoted value this task added; cleanup removes only this one.
    value: String,
}
pub(crate) struct HuaweiDnsTask {
    /// One client for the task: the calls share its connection pool.
    client: reqwest::Client,
    params: HuaweiAuthParams,
    txt_record_info: Mutex<TxtRecordInfo>,
}
impl HuaweiDnsTask {
    pub fn new(url: &str) -> Result<Self> {
        let info = Url::parse(url).map_err(new_error)?;
        let endpoint = info.origin().ascii_serialization();
        let host = info
            .host()
            .map(|host| host.to_string())
            .ok_or(new_error("host is required"))?;
        let mut access_key_id = "".to_string();
        let mut access_key_secret = "".to_string();
        for (k, v) in info.query_pairs() {
            match k.as_ref() {
                "access_key_id" => {
                    access_key_id = v.to_string();
                },
                "access_key_secret" => {
                    access_key_secret = v.to_string();
                },
                _ => {},
            }
        }
        if access_key_id.is_empty() || access_key_secret.is_empty() {
            return Err(new_error(
                "access_key_id and access_key_secret are required",
            ));
        }
        Ok(Self {
            client: new_dns_http_client()?,
            params: HuaweiAuthParams {
                host,
                endpoint,
                access_key_id,
                access_key_secret,
            },
            txt_record_info: Mutex::new(TxtRecordInfo::default()),
        })
    }
}

#[async_trait]
impl AcmeDnsTask for HuaweiDnsTask {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()> {
        let name = RecordName::parse("huawei", domain)?;
        let (record, (zone_id, zone)) =
            resolve_zone("huawei", &name, value, |record| async move {
                find_zone(&self.client, &self.params, &record.zone)
                    .await
                    .map(|probe| match probe {
                        ZoneProbe::Found((name, id)) => {
                            ZoneProbe::Found((id, name))
                        },
                        ZoneProbe::NotHosted => ZoneProbe::NotHosted,
                        ZoneProbe::Unknown(reason) => {
                            ZoneProbe::Unknown(reason)
                        },
                    })
            })
            .await?;
        let record_id =
            add_txt_recordset(&self.client, &self.params, &zone_id, &record)
                .await?;
        info!(
            target: LOG_TARGET,
            provider = "huawei",
            fqdn = record.fqdn,
            zone = record.zone,
            rr = record.rr,
            "dns txt record added"
        );
        let mut info = self.txt_record_info.lock().await;
        info.zone_id = zone_id;
        info.zone = zone;
        info.record_id = record_id;
        info.value = format!("\"{}\"", record.value);
        Ok(())
    }

    async fn done(&self) -> Result<()> {
        let mut info = self.txt_record_info.lock().await;
        if info.record_id.is_empty() {
            return Ok(());
        }
        let Some(mut set) = show_recordset(
            &self.client,
            &self.params,
            &info.zone_id,
            &info.zone,
            &info.record_id,
        )
        .await?
        else {
            info.zone_id.clear();
            info.zone.clear();
            info.record_id.clear();
            info.value.clear();
            return Ok(());
        };
        let before = set.records.len();
        set.records.retain(|value| value != &info.value);
        if set.records.is_empty() {
            delete_recordset(
                &self.client,
                &self.params,
                &info.zone_id,
                &info.zone,
                &info.record_id,
            )
            .await?;
        } else if set.records.len() != before {
            // Another challenge for the same name (the apex and its wildcard)
            // still needs its value: keep the recordset and remove only ours.
            put_recordset(
                &self.client,
                &self.params,
                &RecordsetRef {
                    zone_id: &info.zone_id,
                    zone: &info.zone,
                    id: &info.record_id,
                    fqdn: set.name.trim_end_matches('.'),
                },
                set.ttl.unwrap_or(300),
                &set.records,
            )
            .await?;
        } else {
            warn!(
                target: LOG_TARGET,
                zone = info.zone,
                recordset_id = info.record_id,
                "the dns txt value is not in the recordset; it was changed or removed already"
            );
        }
        info.zone_id.clear();
        info.zone.clear();
        info.record_id.clear();
        info.value.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AcmeDnsTask, HuaweiDnsTask};
    use crate::test_server::{Request, Server};
    use pretty_assertions::assert_eq;
    use std::sync::{Arc, Mutex};

    fn task(url: &str) -> HuaweiDnsTask {
        let mut task = HuaweiDnsTask::new(url).expect("task");
        task.client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        task
    }

    /// A tiny in-memory Huawei DNS: zones are fixed per test, the TXT
    /// recordset of one name holds a list of raw values.
    fn server(
        zones: &'static [&'static str],
        records: Arc<Mutex<Vec<String>>>,
    ) -> impl std::future::Future<Output = Server> {
        Server::start(move |request: &Request| {
            let list_values = |records: &Mutex<Vec<String>>| {
                records
                    .lock()
                    .expect("records")
                    .iter()
                    .map(|value| format!("\"{value}\""))
                    .collect::<Vec<_>>()
            };
            if request.path == "/v2/zones" && request.method == "GET" {
                let name = request.query("name");
                if zones.contains(&name.as_str()) {
                    (
                        200,
                        serde_json::json!({
                            "zones": [{"id": format!("zone-{name}"), "name": format!("{name}.")}],
                            "metadata": {"total_count": 1}
                        })
                        .to_string(),
                    )
                } else {
                    (
                        200,
                        serde_json::json!({
                            "zones": [],
                            "metadata": {"total_count": 0}
                        })
                        .to_string(),
                    )
                }
            } else if request.path.ends_with("/recordsets")
                && request.method == "GET"
            {
                let values = list_values(&records);
                if values.is_empty() {
                    (
                        200,
                        serde_json::json!({
                            "recordsets": [],
                            "metadata": {"total_count": 0}
                        })
                        .to_string(),
                    )
                } else {
                    (
                        200,
                        serde_json::json!({
                            "recordsets": [{
                                "id": "record-1",
                                "name": "_acme-challenge.mh.xxx.com.",
                                "records": values
                            }],
                            "metadata": {"total_count": 1}
                        })
                        .to_string(),
                    )
                }
            } else if request.path.ends_with("/recordsets")
                && request.method == "POST"
            {
                let body = request.json();
                *records.lock().expect("records") = body["records"]
                    .as_array()
                    .expect("records")
                    .iter()
                    .map(|value| {
                        value
                            .as_str()
                            .unwrap_or_default()
                            .trim_matches('"')
                            .to_string()
                    })
                    .collect();
                (200, serde_json::json!({"id": "record-1"}).to_string())
            } else if request.path.ends_with("/recordsets/record-1") {
                match request.method.as_str() {
                    "GET" => (
                        200,
                        serde_json::json!({
                            "id": "record-1",
                            "name": "_acme-challenge.mh.xxx.com.",
                            "records": list_values(&records)
                        })
                        .to_string(),
                    ),
                    "PUT" => {
                        let body = request.json();
                        *records.lock().expect("records") = body["records"]
                            .as_array()
                            .expect("records")
                            .iter()
                            .map(|value| {
                                value
                                    .as_str()
                                    .unwrap_or_default()
                                    .trim_matches('"')
                                    .to_string()
                            })
                            .collect();
                        (200, serde_json::json!({"id": "record-1"}).to_string())
                    },
                    "DELETE" => {
                        records.lock().expect("records").clear();
                        (200, serde_json::json!({"id": "record-1"}).to_string())
                    },
                    method => panic!("unexpected method {method}"),
                }
            } else {
                panic!("unexpected request {} {}", request.method, request.path)
            }
        })
    }

    /// A delegated zone is found by its own name and the full record name is
    /// created there.
    #[tokio::test]
    async fn test_add_uses_a_delegated_zone() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let server = server(&["mh.xxx.com"], records.clone()).await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.mh.xxx.com", "v1")
            .await
            .expect("add");
        assert_eq!(
            vec!["v1".to_string()],
            records.lock().expect("records").clone()
        );
        let calls = server.take();
        assert_eq!("mh.xxx.com", calls[0].query("name"));
        assert_eq!("mh.xxx.com", calls[0].query("name"));
        assert_eq!(
            "_acme-challenge.mh.xxx.com.",
            calls
                .iter()
                .find(|call| call.method == "POST")
                .expect("create")
                .json()["name"]
                .as_str()
                .expect("name")
        );
        task.done().await.expect("done");
        assert!(records.lock().expect("records").is_empty());
    }

    /// When only the parent is hosted, the empty zone list for the longest
    /// candidate makes the caller try the parent.
    #[tokio::test]
    async fn test_add_falls_back_to_the_parent_zone() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let server = server(&["xxx.com"], records.clone()).await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.mh.xxx.com", "v2")
            .await
            .expect("add");
        let calls = server.take();
        let zone_lookups: Vec<String> = calls
            .iter()
            .filter(|call| call.path == "/v2/zones")
            .map(|call| call.query("name"))
            .collect();
        assert_eq!(
            vec!["mh.xxx.com".to_string(), "xxx.com".to_string()],
            zone_lookups
        );
        assert_eq!(
            vec!["v2".to_string()],
            records.lock().expect("records").clone()
        );
    }

    /// The apex and its wildcard share one TXT name. Huawei has one recordset
    /// per name, so the second challenge merges into the first, and cleanup
    /// removes only its own value.
    #[tokio::test]
    async fn test_two_challenges_share_one_recordset() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let server = server(&["xxx.com"], records.clone()).await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let apex = task(&url);
        let wildcard = task(&url);
        apex.add_txt_record("_acme-challenge.mh.xxx.com", "apex")
            .await
            .expect("apex add");
        wildcard
            .add_txt_record("_acme-challenge.mh.xxx.com", "wildcard")
            .await
            .expect("wildcard add");
        assert_eq!(
            vec!["apex".to_string(), "wildcard".to_string()],
            records.lock().expect("records").clone()
        );
        apex.done().await.expect("apex done");
        assert_eq!(
            vec!["wildcard".to_string()],
            records.lock().expect("records").clone()
        );
        wildcard.done().await.expect("wildcard done");
        assert!(records.lock().expect("records").is_empty());
        // A third cleanup has nothing left to do.
        wildcard.done().await.expect("done twice");
        assert_eq!(
            1,
            server
                .take()
                .iter()
                .filter(|c| c.method == "DELETE")
                .count()
        );
    }

    /// A permission failure is reported with the provider, stage and zone.
    #[tokio::test]
    async fn test_zone_lookup_errors_are_reported() {
        let server = Server::start(|_: &Request| {
            (
                403,
                r#"{"error_code":"DNS.0403","error_msg":"You do not have permission."}"#
                    .to_string(),
            )
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        let error = task
            .add_txt_record("_acme-challenge.mh.xxx.com", "v3")
            .await
            .expect_err("forbidden")
            .to_string();
        assert!(error.contains("provider=huawei"), "{error}");
        assert!(error.contains("stage=zone_lookup"), "{error}");
        assert!(error.contains("mh.xxx.com, xxx.com"), "{error}");
        assert!(error.contains("DNS.0403"), "{error}");
        // A scoped credential is refused for both candidates before the
        // order gives up, so the parent zone gets its chance too.
        assert_eq!(2, server.take().len());
    }
}
