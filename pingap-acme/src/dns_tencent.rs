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
use reqwest::header::{CONTENT_TYPE, HOST};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tracing::info;
use url::Url;

type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Deserialize, Debug)]
struct TencentError {
    #[serde(rename = "Code")]
    code: String,
    #[serde(rename = "Message")]
    message: String,
}

#[derive(Deserialize, Debug)]
struct TencentResponse<T> {
    #[serde(rename = "Response")]
    response: TencentResponseInner<T>,
}

#[derive(Deserialize, Debug)]
struct TencentResponseInner<T> {
    #[serde(rename = "Error")]
    error: Option<TencentError>,
    #[serde(flatten)]
    data: Option<T>,
}
#[derive(Deserialize, Debug)]
struct CreateRecordResponse {
    #[serde(rename = "RecordId")]
    record_id: u64,
}

const SERVICE: &str = "dnspod";
const API_VERSION: &str = "2021-03-23";

/// The codes DNSPod answers when the domain is not one the account added.
/// They are how a credential without `DescribeDomainList` permission still
/// finds the hosted zone: try the longest candidate, and only on one of
/// these move on.
const ZONE_MISSING_CODES: [&str; 5] = [
    // CreateRecord with a Domain the account has not added.
    "InvalidParameterValue.DomainNotExists",
    "InvalidParameter.DomainInvalid",
    "InvalidParameter.DomainNotExist",
    "InvalidParameter.DomainNotInAccount",
    "ResourceNotFound.NoDataOfDomain",
];

fn zone_missing(code: &str) -> bool {
    ZONE_MISSING_CODES.contains(&code) || code.contains("DomainNotExist")
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|e| new_error(format!("invalid HMAC key: {e}")))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn new_error(err: impl ToString) -> Error {
    Error::Fail {
        category: "tencent".to_string(),
        message: err.to_string(),
    }
}

/// A DNSPod request that failed: the business code when the API returned
/// one, so a missing zone can be told apart from a permission failure.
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

async fn tencent_cloud_api_request(
    client: &reqwest::Client,
    host: &str,
    endpoint: &str,
    secret_id: &str,
    secret_key: &str,
    action: &str,
    payload_str: &str,
) -> std::result::Result<String, ApiError> {
    // One clock reading for both: taken separately, a request straddling
    // midnight signed with one day and stamped with the next.
    let now = Utc::now();
    let timestamp = now.timestamp();
    let date = now.format("%Y-%m-%d").to_string();

    // canonical request
    let http_request_method = "POST";
    let canonical_uri = "/";
    let canonical_query_string = "";
    let hashed_request_payload = sha256_hex(payload_str.as_bytes());

    let canonical_headers =
        format!("content-type:application/json; charset=utf-8\nhost:{host}\n",);
    let signed_headers = "content-type;host";

    let canonical_request = format!(
        "{http_request_method}\n{canonical_uri}\n{canonical_query_string}\n{canonical_headers}\n{signed_headers}\n{hashed_request_payload}",
    );

    let algorithm = "TC3-HMAC-SHA256";
    let credential_scope = format!("{date}/{SERVICE}/tc3_request");
    let hashed_canonical_request = sha256_hex(canonical_request.as_bytes());

    let string_to_sign = format!(
        "{algorithm}\n{timestamp}\n{credential_scope}\n{hashed_canonical_request}",
    );

    let secret_date =
        hmac_sha256(format!("TC3{secret_key}").as_bytes(), date.as_bytes())
            .map_err(|e| ApiError::new(e.to_string()))?;
    let secret_service = hmac_sha256(&secret_date, SERVICE.as_bytes())
        .map_err(|e| ApiError::new(e.to_string()))?;
    let secret_signing = hmac_sha256(&secret_service, "tc3_request".as_bytes())
        .map_err(|e| ApiError::new(e.to_string()))?;
    let signature = hex::encode(
        hmac_sha256(&secret_signing, string_to_sign.as_bytes())
            .map_err(|e| ApiError::new(e.to_string()))?,
    );

    // authorization header
    let authorization = format!(
        "{algorithm} Credential={secret_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
    );

    let response = client
        .post(endpoint)
        .header(HOST, host)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header("X-TC-Action", action)
        .header("X-TC-Version", API_VERSION)
        .header("X-TC-Timestamp", timestamp.to_string())
        .header("Authorization", authorization)
        .body(payload_str.to_string())
        .send()
        .await
        .map_err(|e| ApiError::new(e.without_url()))?;

    let status = response.status();
    if status.is_success() {
        let body = response.text().await.map_err(ApiError::new)?;
        // check error
        let parsed_resp: TencentResponse<serde_json::Value> =
            serde_json::from_str(&body)
                .map_err(|e| ApiError::new(format!("invalid response: {e}")))?;
        if let Some(error) = parsed_resp.response.error {
            return Err(ApiError {
                message: format!(
                    "Tencent API Error: {} - {}",
                    error.code, error.message
                ),
                code: Some(error.code),
            });
        }
        Ok(body)
    } else {
        let body = response.text().await.map_err(ApiError::new)?;
        Err(ApiError::new(format!("HTTP Error: {status} - {body}")))
    }
}

/// Creates the TXT record in the first candidate zone DNSPod accepts.
///
/// A domain not added to the account is `NotHosted`, so the caller can try
/// the next, shorter candidate. A domain-scoped CAM policy can refuse the
/// longer candidate without saying whether it exists (`Unknown`); the parent
/// is still tried, and the refusal is reported if nothing matches. Every
/// other refusal is an error and is not retried under another zone.
async fn add_tencent_dns_record(
    client: &reqwest::Client,
    host: &str,
    endpoint: &str,
    access_key_id: &str,
    access_key_secret: &str,
    record: &DnsRecord,
) -> Result<ZoneProbe<u64>> {
    let payload = serde_json::json!({
        "Domain": record.zone.clone(),
        "SubDomain": record.rr.clone(),
        "RecordType": record.record_type.clone(),
        "RecordLine": "默认",
        "Value": record.value.clone(),
        "TTL": 600
    });
    match tencent_cloud_api_request(
        client,
        host,
        endpoint,
        access_key_id,
        access_key_secret,
        "CreateRecord",
        &payload.to_string(),
    )
    .await
    {
        Ok(body) => {
            let resp: TencentResponse<CreateRecordResponse> =
                serde_json::from_str(&body).map_err(|e| {
                    fail(
                        "tencent",
                        "create_record",
                        &record.zone,
                        format!("invalid response: {e}"),
                    )
                })?;
            match resp.response.data {
                Some(data) => Ok(ZoneProbe::Found(data.record_id)),
                None => Err(fail(
                    "tencent",
                    "create_record",
                    &record.zone,
                    "add dns fail, response is invalid",
                )),
            }
        },
        Err(e) if e.code.as_deref().is_some_and(zone_missing) => {
            Ok(ZoneProbe::NotHosted)
        },
        Err(e)
            if e.code.as_deref().is_some_and(|code| {
                code.starts_with("OperationDenied")
                    || code == "UnauthorizedOperation"
            }) =>
        {
            Ok(ZoneProbe::Unknown(e.message))
        },
        Err(e) => {
            Err(fail("tencent", "create_record", &record.zone, e.message))
        },
    }
}

async fn delete_tencent_dns_record(
    client: &reqwest::Client,
    host: &str,
    endpoint: &str,
    access_key_id: &str,
    access_key_secret: &str,
    zone: &str,
    record_id: u64,
) -> Result<()> {
    let payload = serde_json::json!({
        "Domain": zone,
        "RecordId": record_id
    });
    tencent_cloud_api_request(
        client,
        host,
        endpoint,
        access_key_id,
        access_key_secret,
        "DeleteRecord",
        &payload.to_string(),
    )
    .await
    .map_err(|e| fail("tencent", "delete_record", zone, e.message))?;
    Ok(())
}

pub(crate) struct TencentDnsTask {
    /// One client for the task: the calls share its connection pool.
    client: reqwest::Client,
    host: String,
    endpoint: String,
    access_key_id: String,
    access_key_secret: String,
    zone: Mutex<String>,
    record: Mutex<u64>,
}

impl TencentDnsTask {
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
            host,
            endpoint,
            access_key_id,
            access_key_secret,
            zone: Mutex::new(String::new()),
            record: Mutex::new(0),
        })
    }
}

#[async_trait]
impl AcmeDnsTask for TencentDnsTask {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()> {
        let name = RecordName::parse("tencent", domain)?;
        let (record, record_id) =
            resolve_zone("tencent", &name, value, |record| async move {
                add_tencent_dns_record(
                    &self.client,
                    &self.host,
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
            provider = "tencent",
            fqdn = record.fqdn,
            zone = record.zone,
            rr = record.rr,
            "dns txt record added"
        );
        let mut zone = self.zone.lock().await;
        *zone = record.zone;
        let mut record_guard = self.record.lock().await;
        *record_guard = record_id;
        Ok(())
    }

    async fn done(&self) -> Result<()> {
        let mut zone = self.zone.lock().await;
        let mut record = self.record.lock().await;
        if *record == 0 {
            return Ok(());
        }
        delete_tencent_dns_record(
            &self.client,
            &self.host,
            &self.endpoint,
            &self.access_key_id,
            &self.access_key_secret,
            &zone,
            *record,
        )
        .await?;
        zone.clear();
        *record = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AcmeDnsTask, TencentDnsTask, hmac_sha256, sha256_hex};
    use crate::test_server::{Request, Server};
    use pretty_assertions::assert_eq;

    fn task(url: &str) -> TencentDnsTask {
        let mut task = TencentDnsTask::new(url).expect("task");
        task.client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        task
    }

    fn refused(url: &str) -> String {
        match TencentDnsTask::new(url) {
            Err(err) => err.to_string(),
            Ok(_) => panic!("{url} was accepted"),
        }
    }

    #[test]
    fn test_tencent_dns_url() {
        let bad = refused("not a url");
        assert_eq!(true, bad.contains("category: tencent"), "{bad}");
        for url in [
            "https://dnspod.tencentcloudapi.com",
            "https://dnspod.tencentcloudapi.com?access_key_id=id",
            "https://dnspod.tencentcloudapi.com?access_key_secret=secret",
        ] {
            let err = refused(url);
            assert_eq!(
                true,
                err.contains(
                    "access_key_id and access_key_secret are required"
                ),
                "{url}: {err}"
            );
        }
        let task = task(
            "https://dnspod.tencentcloudapi.com/?access_key_id=id&access_key_secret=secret",
        );
        assert_eq!("dnspod.tencentcloudapi.com", task.host);
        assert_eq!("https://dnspod.tencentcloudapi.com", task.endpoint);
        assert_eq!("id", task.access_key_id);
        assert_eq!("secret", task.access_key_secret);
    }

    /// The two helpers the TC3 signature is built from.
    #[test]
    fn test_tencent_dns_signing() {
        assert_eq!(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            sha256_hex(b"")
        );
        assert_eq!(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            sha256_hex(b"abc")
        );
        // RFC 4231, test case 1.
        let key = [0x0bu8; 20];
        assert_eq!(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            hex::encode(hmac_sha256(&key, b"Hi There").expect("hmac"))
        );
    }

    /// A delegated zone is used as the DNSPod domain and the subdomain keeps
    /// the labels below it.
    #[tokio::test]
    async fn test_add_uses_a_delegated_zone() {
        let server = Server::start(|request: &Request| {
            let body = request.json();
            match request.headers.iter().find(|(k, _)| k == "x-tc-action") {
                Some((_, action)) if action == "CreateRecord" => {
                    assert_eq!("mh.xxx.com", body["Domain"]);
                    assert_eq!("_acme-challenge", body["SubDomain"]);
                    assert_eq!("TXT", body["RecordType"]);
                    assert_eq!("v1", body["Value"]);
                    (
                        200,
                        r#"{"Response":{"RecordId":11,"RequestId":"r"}}"#
                            .to_string(),
                    )
                },
                Some((_, action)) if action == "DeleteRecord" => {
                    assert_eq!("mh.xxx.com", body["Domain"]);
                    assert_eq!(Some(11), body["RecordId"].as_u64());
                    (200, r#"{"Response":{"RequestId":"r"}}"#.to_string())
                },
                other => panic!("unexpected action {other:?}"),
            }
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.mh.xxx.com", "v1")
            .await
            .expect("add");
        task.done().await.expect("done");
        assert_eq!(2, server.take().len());
    }

    /// When the account only has the parent domain, the missing-domain code
    /// makes the caller try the next candidate.
    #[tokio::test]
    async fn test_add_falls_back_to_the_parent_zone() {
        let server = Server::start(|request: &Request| {
            let body = request.json();
            match body["Domain"].as_str().unwrap_or_default() {
                "mh.xxx.com" => (
                    200,
                    r#"{"Response":{"Error":{"Code":"InvalidParameterValue.DomainNotExists","Message":"The domain is not in the account."},"RequestId":"r"}}"#
                        .to_string(),
                ),
                "xxx.com" => {
                    assert_eq!("_acme-challenge.mh", body["SubDomain"]);
                    (
                        200,
                        r#"{"Response":{"RecordId":12,"RequestId":"r"}}"#
                            .to_string(),
                    )
                },
                other => panic!("unexpected domain {other}"),
            }
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        task.add_txt_record("_acme-challenge.mh.xxx.com", "v2")
            .await
            .expect("add");
        let calls = server.take();
        assert_eq!(2, calls.len());
        assert_eq!("mh.xxx.com", calls[0].json()["Domain"]);
        assert_eq!("xxx.com", calls[1].json()["Domain"]);
        assert_eq!("_acme-challenge.mh", calls[1].json()["SubDomain"]);
    }

    /// An authentication failure is not a missing zone and is reported with
    /// the provider, stage and zone.
    #[tokio::test]
    async fn test_add_reports_auth_failures() {
        let server = Server::start(|_: &Request| {
            (
                200,
                r#"{"Response":{"Error":{"Code":"AuthFailure.SignatureFailure","Message":"The signature is invalid."},"RequestId":"r"}}"#
                    .to_string(),
            )
        })
        .await;
        let url = server.url("access_key_id=id&access_key_secret=secret");
        let task = task(&url);
        let error = task
            .add_txt_record("_acme-challenge.mh.xxx.com", "v3")
            .await
            .expect_err("auth failure")
            .to_string();
        assert!(error.contains("provider=tencent"), "{error}");
        assert!(error.contains("stage=create_record"), "{error}");
        assert!(error.contains("zone=mh.xxx.com"), "{error}");
        assert!(error.contains("AuthFailure.SignatureFailure"), "{error}");
        assert_eq!(1, server.take().len());
    }

    /// A name that is only a zone is refused before any request.
    #[tokio::test]
    async fn test_tencent_dns_stops_before_a_request() {
        let task = task(
            "https://dnspod.tencentcloudapi.com?access_key_id=id&access_key_secret=secret",
        );
        task.done().await.expect("done with no record");
        let error = task
            .add_txt_record("example.com", "v")
            .await
            .expect_err("a name that is only a zone was accepted")
            .to_string();
        assert!(error.contains("invalid record name"), "{error}");
    }
}
