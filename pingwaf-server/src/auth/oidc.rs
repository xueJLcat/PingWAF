//! Minimal OpenID Connect client for the console.
//!
//! The site OIDC gate runs on the data plane; the console flow lives entirely
//! in the control plane. This module only implements discovery, authorization
//! code exchange and ID-token validation. State, nonce and PKCE bookkeeping
//! live in `api::oidc_login` because they are tied to the browser handshake.

use std::time::Duration;

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::models::console_oidc_provider;

/// Discovery document subset we use.
#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

#[derive(Debug)]
pub struct OidcError(pub String);

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OidcError {}

impl From<reqwest::Error> for OidcError {
    fn from(err: reqwest::Error) -> Self {
        Self(format!("OIDC request failed: {err}"))
    }
}

impl From<jsonwebtoken::errors::Error> for OidcError {
    fn from(err: jsonwebtoken::errors::Error) -> Self {
        Self(format!("OIDC token rejected: {err}"))
    }
}

fn client() -> Result<reqwest::Client, OidcError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(OidcError::from)
}

fn endpoint_ok(raw: &str, allow_insecure: bool) -> Result<Url, OidcError> {
    let url = Url::parse(raw).map_err(|_| {
        OidcError("provider returned an invalid endpoint URL".into())
    })?;
    if url.scheme() != "https" && !(allow_insecure && url.scheme() == "http") {
        return Err(OidcError("provider endpoints must use https".into()));
    }
    Ok(url)
}

/// Fetches and validates the provider discovery document.
pub async fn discover(
    provider: &console_oidc_provider::Model,
) -> Result<Discovery, OidcError> {
    let issuer = provider.issuer.trim_end_matches('/');
    let url = format!("{issuer}/.well-known/openid-configuration");
    let response = client()?.get(&url).send().await?;
    if !response.status().is_success() {
        return Err(OidcError(format!(
            "discovery returned HTTP {}",
            response.status()
        )));
    }
    let bytes = response.bytes().await?;
    if bytes.len() > 1_048_576 {
        return Err(OidcError("discovery document is too large".into()));
    }
    let discovery: Discovery =
        serde_json::from_slice(&bytes).map_err(|err| {
            OidcError(format!("invalid discovery document: {err}"))
        })?;
    if discovery.issuer.trim_end_matches('/') != issuer {
        return Err(OidcError(
            "discovery issuer does not match the configured issuer".into(),
        ));
    }
    let _ = endpoint_ok(
        &discovery.authorization_endpoint,
        provider.allow_insecure_http,
    )?;
    let _ =
        endpoint_ok(&discovery.token_endpoint, provider.allow_insecure_http)?;
    let _ = endpoint_ok(&discovery.jwks_uri, provider.allow_insecure_http)?;
    Ok(discovery)
}

/// Exchanges an authorization code for tokens.
pub async fn exchange_code(
    provider: &console_oidc_provider::Model,
    discovery: &Discovery,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<Value, OidcError> {
    let form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
        ("client_id", provider.client_id.as_str()),
    ];
    let http = client()?;
    let response = if provider.client_secret.is_empty() {
        http.post(&discovery.token_endpoint)
            .form(&form)
            .send()
            .await?
    } else {
        // RFC 6749 §2.3.1: HTTP Basic is the standard confidential-client
        // authentication. Some providers only accept the form field, so a
        // failed Basic attempt is retried once with client_secret in the body.
        let basic = http
            .post(&discovery.token_endpoint)
            .basic_auth(&provider.client_id, Some(&provider.client_secret))
            .form(&form)
            .send()
            .await?;
        if basic.status().is_success() {
            basic
        } else {
            let mut form = form.clone();
            form.push(("client_secret", provider.client_secret.as_str()));
            http.post(&discovery.token_endpoint)
                .form(&form)
                .send()
                .await?
        }
    };
    if !response.status().is_success() {
        return Err(OidcError(format!(
            "token endpoint returned HTTP {}",
            response.status()
        )));
    }
    let bytes = response.bytes().await?;
    if bytes.len() > 1_048_576 {
        return Err(OidcError("token response is too large".into()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|err| OidcError(format!("invalid token response: {err}")))
}

/// Fetches the provider JWKS.
pub async fn jwks(
    _provider: &console_oidc_provider::Model,
    discovery: &Discovery,
) -> Result<JwkSet, OidcError> {
    let response = client()?.get(&discovery.jwks_uri).send().await?;
    if !response.status().is_success() {
        return Err(OidcError(format!(
            "JWKS endpoint returned HTTP {}",
            response.status()
        )));
    }
    let bytes = response.bytes().await?;
    if bytes.len() > 1_048_576 {
        return Err(OidcError("JWKS document is too large".into()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|err| OidcError(format!("invalid JWKS: {err}")))
}

fn allowed_algorithm(alg: Algorithm) -> bool {
    matches!(alg, Algorithm::RS256 | Algorithm::ES256 | Algorithm::PS256)
}

/// Validates the ID token and returns its claims.
pub fn validate_id_token(
    provider: &console_oidc_provider::Model,
    jwks: &JwkSet,
    id_token: &str,
    nonce: &str,
) -> Result<Value, OidcError> {
    let header = decode_header(id_token)?;
    if !allowed_algorithm(header.alg) {
        return Err(OidcError("ID token uses a disallowed algorithm".into()));
    }
    let key = match header.kid.as_deref().and_then(|kid| jwks.find(kid)) {
        Some(jwk) => DecodingKey::from_jwk(jwk)?,
        None => {
            let jwk = jwks
                .keys
                .first()
                .ok_or_else(|| OidcError("JWKS contains no keys".into()))?;
            DecodingKey::from_jwk(jwk)?
        },
    };
    let mut validation = Validation::new(header.alg);
    validation.leeway = 60;
    validation.set_issuer(&[provider.issuer.trim_end_matches('/')]);
    validation.set_audience(&[provider.client_id.as_str()]);
    validation.validate_nbf = true;
    let token = decode::<Value>(id_token, &key, &validation)?;
    let claims = token.claims;
    let claim_nonce = claims.get("nonce").and_then(Value::as_str);
    if claim_nonce != Some(nonce) {
        return Err(OidcError("ID token nonce does not match".into()));
    }
    // With multiple audiences the authorized party must name this client.
    if let Some(aud) = claims.get("aud").and_then(Value::as_array) {
        if aud.len() > 1 {
            let azp = claims.get("azp").and_then(Value::as_str);
            if azp != Some(provider.client_id.as_str()) {
                return Err(OidcError("ID token azp does not match".into()));
            }
        }
    }
    Ok(claims)
}

/// Extracts a string claim.
pub fn claim_str<'a>(claims: &'a Value, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str)
}

/// Extracts a boolean claim.
pub fn claim_bool(claims: &Value, name: &str) -> Option<bool> {
    claims.get(name).and_then(Value::as_bool)
}

/// Reads a dotted claim path (for example `realm_access.roles`).
pub fn claim_path<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = claims;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn claim_paths_read_nested_values() {
        let claims =
            json!({"groups": ["admins"], "realm_access": {"roles": ["ops"]}});
        assert_eq!(claim_str(&claims, "groups"), None);
        assert_eq!(
            claim_path(&claims, "realm_access.roles")
                .and_then(Value::as_array)
                .map(|v| v.len()),
            Some(1)
        );
        assert_eq!(
            claim_bool(&json!({"email_verified": true}), "email_verified"),
            Some(true)
        );
        assert_eq!(claim_str(&json!({"sub": "abc"}), "sub"), Some("abc"));
    }

    #[test]
    fn endpoints_require_https_unless_insecure_is_allowed() {
        assert!(endpoint_ok("https://idp.example.com/token", false).is_ok());
        assert!(endpoint_ok("http://idp.example.com/token", false).is_err());
        assert!(endpoint_ok("http://idp.example.com/token", true).is_ok());
    }

    #[test]
    fn only_strong_asymmetric_algorithms_are_allowed() {
        assert!(allowed_algorithm(Algorithm::RS256));
        assert!(allowed_algorithm(Algorithm::ES256));
        assert!(!allowed_algorithm(Algorithm::HS256));
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;

    const TEST_KEY: &str =
        include_str!("../../tests/fixtures/oidc_test_key.txt");

    fn provider() -> console_oidc_provider::Model {
        console_oidc_provider::Model {
            id: uuid::Uuid::new_v4(),
            name: "test".into(),
            enabled: true,
            issuer: "https://issuer.test".into(),
            client_id: "console-client".into(),
            client_secret: "secret".into(),
            scopes: serde_json::json!(["openid"]),
            auto_provision: false,
            allow_private_network: false,
            allow_insecure_http: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    fn jwks() -> JwkSet {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/oidc_test_jwks.json"
        ))
        .unwrap()
    }

    fn token(nonce: &str, audience: &str) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key".into());
        let now = chrono::Utc::now().timestamp();
        let claims = json!({
            "iss": "https://issuer.test",
            "aud": audience,
            "sub": "subject-1",
            "nonce": nonce,
            "email": "user@example.com",
            "email_verified": true,
            "iat": now,
            "exp": now + 300
        });
        encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(TEST_KEY.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn a_valid_id_token_is_accepted() {
        let claims = validate_id_token(
            &provider(),
            &jwks(),
            &token("nonce-1", "console-client"),
            "nonce-1",
        )
        .unwrap();
        assert_eq!(claim_str(&claims, "sub"), Some("subject-1"));
    }

    #[test]
    fn nonce_and_audience_mismatches_are_rejected() {
        let provider = provider();
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &token("nonce-1", "console-client"),
            "nonce-2"
        )
        .is_err());
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &token("nonce-1", "other-client"),
            "nonce-1"
        )
        .is_err());
    }
}
