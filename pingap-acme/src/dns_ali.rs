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
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha1::Sha1;
use std::collections::BTreeMap;
use tokio::sync::Mutex;
use tracing::{info, warn};
use url::Url;

type Result<T, E = Error> = std::result::Result<T, E>;

/// What Aliyun answers when the named zone is not hosted by the account. It
/// is how a credential without `DescribeDomains` permission still finds the
/// hosted zone: try the longest candidate, and only on this code move on.
const ZONE_MISSING: &str = "InvalidDomainName.NoExist";

/// What Aliyun says of a record that is there already: one of the same
/// name, type and value. A second value under a name is no duplicate.
const DUPLICATE_RECORD: &str = "DomainRecordDuplicate";

fn new_error(err: impl ToString) -> Error {
    Error::Fail {
        category: "ali".to_string(),
        message: err.to_string(),
    }
}

/// A request Aliyun refused: the error, and the code it was refused with.
struct ApiError {
    code: Option<String>,
    message: String,
}

impl ApiError {
    fn new(message: impl ToString) -> Self {
        Self {
            code: None,
            message: message.to_string(),
        }
    }
}

#[derive(Deserialize, Debug)]
struct AddRecordResponse {
    #[serde(rename = "RecordId")]
    record_id: String,
}

#[derive(Deserialize, Debug)]
struct DomainRecord {
    #[serde(rename = "RecordId")]
    record_id: String,
    #[serde(rename = "Value")]
    value: String,
}

#[derive(Deserialize, Debug, Default)]
struct DomainRecords {
    #[serde(rename = "Record", default)]
    record: Vec<DomainRecord>,
}

#[derive(Deserialize, Debug)]
struct DescribeRecordsResponse {
    #[serde(rename = "DomainRecords", default)]
    domain_records: DomainRecords,
}

/// The `Code` of what Aliyun answers a request it refuses with.
fn error_code(body: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct ErrorResponse {
        #[serde(rename = "Code")]
        code: String,
    }
    serde_json::from_str::<ErrorResponse>(body)
        .ok()
        .map(|response| response.code)
}

/// Aliyun's signature encoding: RFC 3986 unreserved characters as they
/// are, everything else `%XX` - a space is `%20`, not `+`, and `*` is
/// `%2A`. The form encoder used before got those two wrong.
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
        {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Aliyun API request
async fn ali_api_request(
    client: &reqwest::Client,
    endpoint: &str,
    access_key_id: &str,
    access_key_secret: &str,
    // btree is ordered map
    params: &mut BTreeMap<&str, String>,
) -> std::result::Result<String, ApiError> {
    // add all common params
    params.insert("Format", "JSON".to_string());
    params.insert("Version", "2015-01-09".to_string());
    params.insert("AccessKeyId", access_key_id.to_string());
    params.insert("SignatureMethod", "HMAC-SHA1".to_string());
    params.insert("SignatureVersion", "1.0".to_string());
    params.insert(
        "Timestamp",
        Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    );
    params.insert("SignatureNonce", uuid::Uuid::new_v4().to_string());

    // construct canonicalized query string
    let canonicalized_query_string = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<String>>()
        .join("&");

    // construct string to sign
    let string_to_sign = format!(
        "GET&{}&{}",
        percent_encode("/"),
        percent_encode(&canonicalized_query_string)
    );

    // calculate signature
    let signing_key = format!("{access_key_secret}&");
    type HmacSha1 = Hmac<Sha1>;
    let mut mac = HmacSha1::new_from_slice(signing_key.as_bytes())
        .map_err(|e| ApiError::new(e.to_string()))?;
    mac.update(string_to_sign.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());

    // assemble final request url and send request
    let request_url = format!(
        "{endpoint}?{canonicalized_query_string}&Signature={}",
        percent_encode(&signature)
    );

    // Without the url in the error: it has the access key id and the
    // signature of the request in its query.
    let response = client
        .get(&request_url)
        .send()
        .await
        .map_err(|e| ApiError::new(e.without_url()))?;

    if response.status().is_success() {
        Ok(response.text().await.map_err(ApiError::new)?)
    } else {
        let status = response.status();
        let error_body = response.text().await.map_err(ApiError::new)?;
        Err(ApiError {
            code: error_code(&error_body),
            message: format!("API Error: {status} - {error_body}"),
        })
    }
}

/// Creates the TXT record in the first candidate zone Aliyun accepts.
///
/// A zone Aliyun does not host is `NotHosted`, so the caller can try the
/// next, shorter candidate. A refusal scoped to one domain (a RAM policy
/// that only allows `xxx.com`, not `mh.xxx.com`) is `Unknown`: the parent is
/// still worth trying, but the refusal is reported if nothing matches.
/// Every other failure is an error and is never retried under another zone.
async fn add_ali_dns_record(
    client: &reqwest::Client,
    endpoint: &str,
    access_key_id: &str,
    access_key_secret: &str,
    record: &DnsRecord,
) -> Result<ZoneProbe<String>> {
    let mut params = BTreeMap::new();
    params.insert("Action", "AddDomainRecord".to_string());
    params.insert("DomainName", record.zone.clone());
    params.insert("RR", record.rr.clone());
    params.insert("Type", record.record_type.clone());
    params.insert("Value", record.value.clone());

    match ali_api_request(
        client,
        endpoint,
        access_key_id,
        access_key_secret,
        &mut params,
    )
    .await
    {
        Ok(body) => {
            let response: AddRecordResponse = serde_json::from_str(&body)
                .map_err(|e| {
                    fail(
                        "ali",
                        "create_record",
                        &record.zone,
                        format!("invalid response: {e}"),
                    )
                })?;
            Ok(ZoneProbe::Found(response.record_id))
        },
        Err(e) if e.code.as_deref() == Some(ZONE_MISSING) => {
            Ok(ZoneProbe::NotHosted)
        },
        // A domain-scoped RAM policy refuses the longer candidate before it
        // can answer whether the zone exists. Try the parent, and keep this
        // text for the error if no candidate is allowed.
        Err(e)
            if e.code
                .as_deref()
                .is_some_and(|code| code.starts_with("Forbidden")) =>
        {
            Ok(ZoneProbe::Unknown(e.message))
        },
        Err(e) if e.code.as_deref() == Some(DUPLICATE_RECORD) => {
            // A record with this very value is one an order before this one
            // put there and did not get to remove: the process was stopped, or
            // the order ran out of time. The CA hands out the challenge of an
            // order it has not seen finished again, so the next order asks for
            // the same value - and Aliyun refuses a record that exists. The
            // record is what the CA is to find, so it is used as it is, and
            // removed with the others when the order is done.
            match find_ali_dns_record(
                client,
                endpoint,
                access_key_id,
                access_key_secret,
                record,
            )
            .await
            {
                Ok(Some(record_id)) => {
                    info!(
                        target: LOG_TARGET,
                        domain = record.fqdn,
                        record_id,
                        "the dns txt record is there already, taking it over"
                    );
                    Ok(ZoneProbe::Found(record_id))
                },
                // It is there all the same, Aliyun has said so: the order
                // goes on, and this record is left behind.
                found => {
                    warn!(
                        target: LOG_TARGET,
                        domain = record.fqdn,
                        error = found.err().map(|e| e.to_string()),
                        "the dns txt record is there already and was not found to take over: it will not be removed"
                    );
                    Ok(ZoneProbe::Found(String::new()))
                },
            }
        },
        Err(e) => Err(fail("ali", "create_record", &record.zone, e.message)),
    }
}

/// The id of the TXT record of `record.fqdn` that holds `record.value`.
async fn find_ali_dns_record(
    client: &reqwest::Client,
    endpoint: &str,
    access_key_id: &str,
    access_key_secret: &str,
    record: &DnsRecord,
) -> Result<Option<String>> {
    let mut params = BTreeMap::new();
    params.insert("Action", "DescribeSubDomainRecords".to_string());
    params.insert("SubDomain", record.fqdn.clone());
    params.insert("DomainName", record.zone.clone());
    params.insert("Type", "TXT".to_string());
    params.insert("PageSize", "100".to_string());

    let response_body = ali_api_request(
        client,
        endpoint,
        access_key_id,
        access_key_secret,
        &mut params,
    )
    .await
    .map_err(|e| fail("ali", "find_record", &record.zone, e.message))?;
    let response: DescribeRecordsResponse =
        serde_json::from_str(&response_body).map_err(|e| {
            fail(
                "ali",
                "find_record",
                &record.zone,
                format!("invalid response: {e}"),
            )
        })?;
    Ok(response
        .domain_records
        .record
        .into_iter()
        .find(|item| item.value == record.value)
        .map(|item| item.record_id))
}

async fn delete_ali_dns_record(
    client: &reqwest::Client,
    endpoint: &str,
    access_key_id: &str,
    access_key_secret: &str,
    record_id: &str,
) -> Result<String> {
    let mut params = BTreeMap::new();
    params.insert("Action", "DeleteDomainRecord".to_string());
    params.insert("RecordId", record_id.to_string());

    ali_api_request(
        client,
        endpoint,
        access_key_id,
        access_key_secret,
        &mut params,
    )
    .await
    .map_err(|e| fail("ali", "delete_record", "", e.message))
}

pub(crate) struct AliDnsTask {
    /// One client for the task: the calls share its connection pool.
    client: reqwest::Client,
    access_key_id: String,
    access_key_secret: String,
    endpoint: String,
    record: Mutex<String>,
}

impl AliDnsTask {
    pub fn new(url: &str) -> Result<Self> {
        let info = Url::parse(url).map_err(new_error)?;
        let endpoint = info.origin().ascii_serialization();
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
                "access_key_id or access_key_secret is required",
            ));
        }

        Ok(Self {
            client: new_dns_http_client()?,
            access_key_id,
            access_key_secret,
            endpoint,
            record: Mutex::new(String::new()),
        })
    }
}

#[async_trait]
impl AcmeDnsTask for AliDnsTask {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()> {
        let name = RecordName::parse("ali", domain)?;
        let (record, record_id) =
            resolve_zone("ali", &name, value, |record| async move {
                add_ali_dns_record(
                    &self.client,
                    &self.endpoint,
                    &self.access_key_id,
                    &self.access_key_secret,
                    &record,
                )
                .await
            })
            .await?;
        info!(
            target: LOG_TARGET,
            provider = "ali",
            fqdn = record.fqdn,
            zone = record.zone,
            rr = record.rr,
            "dns txt record added"
        );
        let mut record_id_guard = self.record.lock().await;
        *record_id_guard = record_id;
        Ok(())
    }

    async fn done(&self) -> Result<()> {
        let mut record = self.record.lock().await;
        if record.is_empty() {
            return Ok(());
        }
        delete_ali_dns_record(
            &self.client,
            &self.endpoint,
            &self.access_key_id,
            &self.access_key_secret,
            &record,
        )
        .await?;
        *record = String::new();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AcmeDnsTask, AliDnsTask, percent_encode};
    use crate::test_server::{Request, Server};
    use pretty_assertions::assert_eq;

    fn task(url: &str) -> AliDnsTask {
        let mut task = AliDnsTask::new(url).expect("task");
        // Straight to the address it is given, whatever proxy the
        // environment of the test run names.
        task.client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        task
    }

    fn add_record(request: &Request) -> (String, String, String) {
        (
            request.query("DomainName"),
            request.query("RR"),
            request.query("Type"),
        )
    }

    /// The zone is the registrable domain, and the relative name keeps the
    /// subdomain labels: `*.mh.xxx.com` publishes
    /// `_acme-challenge.mh.xxx.com` as `_acme-challenge.mh` in `xxx.com`.
    ///
    /// The account only hosts `xxx.com`, so the longest candidate is refused
    /// as a missing zone and the parent is used.
    #[tokio::test]
    async fn test_add_uses_the_registrable_domain() {
        let server = Server::start(|request: &Request| match request
            .query("Action")
            .as_str()
        {
            "AddDomainRecord" => match request.query("DomainName").as_str() {
                "mh.xxx.com" => (
                    400,
                    r#"{"Code":"InvalidDomainName.NoExist","Message":"The specified domain name does not exist."}"#.to_string(),
                ),
                "xxx.com" => (
                    200,
                    r#"{"RequestId":"r","RecordId":"1001"}"#.to_string(),
                ),
                other => panic!("unexpected zone {other}"),
            },
            "DeleteDomainRecord" => {
                (200, r#"{"RequestId":"r","RecordId":"x"}"#.to_string())
            },
            action => panic!("unexpected action {action}"),
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.mh.xxx.com", "v1")
            .await
            .expect("add");
        let calls = server.take();
        assert_eq!(2, calls.len());
        assert_eq!(
            (
                "xxx.com".to_string(),
                "_acme-challenge.mh".to_string(),
                "TXT".to_string()
            ),
            add_record(&calls[1])
        );
        assert_eq!("v1", calls[1].query("Value"));

        task.done().await.expect("done");
        let calls = server.take();
        assert_eq!(1, calls.len());
        assert_eq!("DeleteDomainRecord", calls[0].query("Action"));
        assert_eq!("1001", calls[0].query("RecordId"));
        // Done once: a second call has nothing left to remove.
        task.done().await.expect("done");
        assert!(server.take().is_empty());
    }

    /// A subdomain delegated to Aliyun as its own zone is used as-is: the
    /// parent would not contain the record.
    #[tokio::test]
    async fn test_add_uses_a_delegated_zone() {
        let server = Server::start(|request: &Request| {
            match request.query("Action").as_str() {
                "AddDomainRecord" => {
                    assert_eq!("mh.xxx.com", request.query("DomainName"));
                    assert_eq!("_acme-challenge", request.query("RR"));
                    (200, r#"{"RequestId":"r","RecordId":"1002"}"#.to_string())
                },
                "DeleteDomainRecord" => {
                    assert_eq!("1002", request.query("RecordId"));
                    (200, r#"{"RequestId":"r","RecordId":"x"}"#.to_string())
                },
                action => panic!("unexpected action {action}"),
            }
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.mh.xxx.com", "v2")
            .await
            .expect("add");
        let calls = server.take();
        assert_eq!(1, calls.len());
        assert_eq!(
            (
                "mh.xxx.com".to_string(),
                "_acme-challenge".to_string(),
                "TXT".to_string()
            ),
            add_record(&calls[0])
        );
        task.done().await.expect("done");
        assert_eq!("1002", server.take()[0].query("RecordId"));
    }

    /// A RAM policy scoped to `xxx.com` refuses the longer candidate before
    /// it can answer whether `mh.xxx.com` exists. The parent is tried, and
    /// the record lands there: an existing domain-scoped credential keeps
    /// working without a new permission.
    #[tokio::test]
    async fn test_domain_scoped_permission_falls_back_to_the_parent() {
        let server = Server::start(|request: &Request| match request
            .query("Action")
            .as_str()
        {
            "AddDomainRecord" => match request.query("DomainName").as_str() {
                "mh.xxx.com" => (
                    403,
                    r#"{"Code":"Forbidden.RAM","Message":"User not authorized to operate on the specified resource."}"#.to_string(),
                ),
                "xxx.com" => (
                    200,
                    r#"{"RequestId":"r","RecordId":"1004"}"#.to_string(),
                ),
                other => panic!("unexpected zone {other}"),
            },
            "DeleteDomainRecord" => {
                (200, r#"{"RequestId":"r","RecordId":"x"}"#.to_string())
            },
            action => panic!("unexpected action {action}"),
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.mh.xxx.com", "v4")
            .await
            .expect("parent zone is in scope");
        let calls = server.take();
        assert_eq!(2, calls.len());
        assert_eq!("mh.xxx.com", calls[0].query("DomainName"));
        assert_eq!("xxx.com", calls[1].query("DomainName"));
        assert_eq!("_acme-challenge.mh", calls[1].query("RR"));
    }

    /// A credential that cannot add in any candidate still fails with a
    /// diagnosable error: the provider, the candidates and the refusal.
    #[tokio::test]
    async fn test_add_reports_scope_denied_after_all_candidates() {
        let server = Server::start(|_: &Request| {
            (
                403,
                r#"{"Code":"Forbidden.RAM","Message":"User not authorized to operate on the specified resource."}"#.to_string(),
            )
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        let error = task
            .add_txt_record("_acme-challenge.mh.xxx.com", "v5")
            .await
            .expect_err("permission denied")
            .to_string();
        assert!(error.contains("provider=ali"), "{error}");
        assert!(error.contains("stage=zone_lookup"), "{error}");
        assert!(error.contains("mh.xxx.com, xxx.com"), "{error}");
        assert!(error.contains("Forbidden.RAM"), "{error}");
        assert!(!error.contains("access_key_secret"), "{error}");
        assert_eq!(2, server.take().len());
    }

    /// Every candidate is refused as missing: the error names them all, so
    /// an operator can see whether the delegation or the permission is wrong.
    #[tokio::test]
    async fn test_add_reports_when_no_zone_is_hosted() {
        let server = Server::start(|_: &Request| {
            (
                400,
                r#"{"Code":"InvalidDomainName.NoExist","Message":"The specified domain name does not exist."}"#.to_string(),
            )
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        let error = task
            .add_txt_record("_acme-challenge.api.mh.xxx.com", "v5")
            .await
            .expect_err("no zone")
            .to_string();
        assert!(error.contains("provider=ali"), "{error}");
        assert!(error.contains("stage=zone_lookup"), "{error}");
        assert!(
            error.contains("api.mh.xxx.com, mh.xxx.com, xxx.com"),
            "{error}"
        );
        assert_eq!(3, server.take().len());
    }

    /// A record left behind by an interrupted order is taken over and
    /// removed, instead of failing every later order with a duplicate.
    #[tokio::test]
    async fn test_add_takes_over_a_record_that_is_there() {
        let server = Server::start(|request: &Request| {
            match request.query("Action").as_str() {
                "AddDomainRecord" => (
                    400,
                    r#"{"Code":"DomainRecordDuplicate","Message":"The DNS record already exists."}"#.to_string(),
                ),
                "DescribeSubDomainRecords" => (
                    200,
                    r#"{"TotalCount":2,"PageSize":100,"RequestId":"r","DomainRecords":{"Record":[{"RR":"_acme-challenge","Value":"of-the-other-name","RecordId":"2001","Type":"TXT","DomainName":"example.com","TTL":600},{"RR":"_acme-challenge","Value":"left-behind","RecordId":"2002","Type":"TXT","DomainName":"example.com","TTL":600}]},"PageNumber":1}"#.to_string(),
                ),
                "DeleteDomainRecord" => {
                    (200, r#"{"RequestId":"r","RecordId":"x"}"#.to_string())
                },
                action => panic!("unexpected action {action}"),
            }
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.example.com", "left-behind")
            .await
            .expect("take over");
        let calls = server.take();
        assert_eq!(2, calls.len());
        assert_eq!("AddDomainRecord", calls[0].query("Action"));
        assert_eq!("DescribeSubDomainRecords", calls[1].query("Action"));
        assert_eq!("_acme-challenge.example.com", calls[1].query("SubDomain"));
        assert_eq!("example.com", calls[1].query("DomainName"));
        task.done().await.expect("done");
        let calls = server.take();
        assert_eq!(1, calls.len());
        assert_eq!("2002", calls[0].query("RecordId"));
    }

    /// The apex and its wildcard share one TXT name with two values: two
    /// separate records, each removed by its own id.
    #[tokio::test]
    async fn test_two_challenges_add_two_values() {
        let server = Server::start(|request: &Request| {
            match request.query("Action").as_str() {
                "AddDomainRecord" => {
                    let id = request.query("Value");
                    (200, format!(r#"{{"RequestId":"r","RecordId":"{id}"}}"#))
                },
                "DeleteDomainRecord" => {
                    (200, r#"{"RequestId":"r","RecordId":"x"}"#.to_string())
                },
                action => panic!("unexpected action {action}"),
            }
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let apex = task(&url);
        let wildcard = task(&url);
        apex.add_txt_record("_acme-challenge.example.com", "apex")
            .await
            .expect("apex");
        wildcard
            .add_txt_record("_acme-challenge.example.com", "wildcard")
            .await
            .expect("wildcard");
        let calls = server.take();
        assert_eq!(2, calls.len());
        assert_eq!("_acme-challenge", calls[0].query("RR"));
        assert_eq!("_acme-challenge", calls[1].query("RR"));
        assert_eq!("apex", calls[0].query("Value"));
        assert_eq!("wildcard", calls[1].query("Value"));
        apex.done().await.expect("apex done");
        wildcard.done().await.expect("wildcard done");
        let deletes: Vec<String> = server
            .take()
            .into_iter()
            .filter(|call| call.query("Action") == "DeleteDomainRecord")
            .map(|call| call.query("RecordId"))
            .collect();
        assert_eq!(vec!["apex".to_string(), "wildcard".to_string()], deletes);
    }

    /// A rate limit is not a missing zone: it must fail immediately with the
    /// provider, stage and zone instead of being retried under the parent.
    #[tokio::test]
    async fn test_rate_limit_is_not_retried_as_a_missing_zone() {
        let server = Server::start(|_: &Request| {
            (
                429,
                r#"{"Code":"Throttling.User","Message":"Request was denied due to user flow control."}"#
                    .to_string(),
            )
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        let error = task
            .add_txt_record("_acme-challenge.mh.xxx.com", "v6")
            .await
            .expect_err("throttled")
            .to_string();
        assert!(error.contains("provider=ali"), "{error}");
        assert!(error.contains("stage=create_record"), "{error}");
        assert!(error.contains("zone=mh.xxx.com"), "{error}");
        assert!(error.contains("429"), "{error}");
        assert!(error.contains("Throttling.User"), "{error}");
        assert_eq!(1, server.take().len());
    }

    #[test]
    fn test_percent_encode() {
        assert_eq!("abc-_.~", percent_encode("abc-_.~"));
        assert_eq!("a%20b%2Ac", percent_encode("a b*c"));
        assert_eq!(
            "2024-01-01T00%3A00%3A00Z",
            percent_encode("2024-01-01T00:00:00Z")
        );
        assert_eq!("%2F%3D%26", percent_encode("/=&"));
    }
}
