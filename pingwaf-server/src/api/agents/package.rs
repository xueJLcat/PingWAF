//! Installation happens before there is a registered agent or upgrade JWT.
//! Use exactly the same credential gate as RegisterAgent. No filesystem paths,
//! release feeds, redirects or user-selected assets are involved.
use super::{
    parse_endpoint, ApiError, AppState, ControlPlaneEndpoint, EnrollmentTls,
};
use crate::api::keys::{authenticate_api_key, key_allows_agent};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

struct Archive {
    version: &'static str,
    sha256: &'static str,
    bytes: &'static [u8],
}

#[cfg(bundled_agent)]
const ARCHIVE: Option<Archive> = Some(Archive {
    version: env!("PINGWAF_RELEASE_TAG"),
    sha256: env!("PINGWAF_AGENT_SHA256"),
    bytes: include_bytes!(env!("PINGWAF_AGENT_PACKAGE")),
});
#[cfg(not(bundled_agent))]
const ARCHIVE: Option<Archive> = None;

fn archive() -> Result<&'static Archive, ApiError> {
    static PACKAGE: Option<Archive> = ARCHIVE;
    PACKAGE.as_ref().ok_or_else(|| ApiError::ServiceUnavailable(
        "This server build has no embedded agent package. Use a native build with the matching Linux AMD64 agent.".into(),
    ).with_code("agent.package_unavailable"))
}

#[derive(Debug, Serialize)]
pub struct PackageInfo {
    version: &'static str,
    platform: &'static str,
    sha256: &'static str,
    origin: String,
}

pub(super) async fn download(
    State(state): State<AppState>,
    Path((version, platform)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            ApiError::Unauthorized("an agent API key is required".into())
        })?;
    let (key, _) = authenticate_api_key(&state.db, token).await?;
    if !key_allows_agent(&key) {
        return Err(ApiError::Forbidden("agent permission required".into()));
    }
    let package = archive()?;
    if package.version != version || platform != "linux-amd64.tar.xz" {
        return Err(ApiError::NotFound(
            "no agent package for this version or platform".into(),
        ));
    }
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "private, no-store"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"pingwaf-agent-linux-amd64.tar.xz\"",
            ),
        ],
        package.bytes,
    )
        .into_response())
}

pub(super) fn forwarded_https(state: &AppState, headers: &HeaderMap) -> bool {
    state.config.passkey_trust_forwarded_proto
        && headers
            .get("x-forwarded-proto")
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.split(',').next())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("https"))
}

pub(super) fn console_origin(
    state: &AppState,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
) -> Result<ControlPlaneEndpoint, ApiError> {
    // A configured origin takes precedence. Never take a download destination
    // from server_url (the gRPC listener), Referer or X-Forwarded-Host.
    let config = &state.config;
    let raw = if let Some(origin) = config
        .public_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        origin
            .trim()
            .strip_suffix('/')
            .unwrap_or(origin.trim())
            .to_string()
    } else {
        let host = config
            .public_host
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| headers.get(header::HOST).and_then(|h| h.to_str().ok()))
            .or_else(|| uri.authority().map(|a| a.as_str()))
            .ok_or_else(|| {
                ApiError::BadRequest("missing console host".into())
            })?;
        let scheme = if state.control_tls.is_enabled()
            || forwarded_https(state, headers)
        {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{host}")
    };
    parse_origin(&raw)
}

fn parse_origin(raw: &str) -> Result<ControlPlaneEndpoint, ApiError> {
    let origin = parse_endpoint(
        raw,
        if raw.starts_with("https://") {
            "443"
        } else {
            "80"
        },
    )
    .map_err(|_| {
        ApiError::BadRequest(
            "invalid console origin; expected scheme, host and optional port"
                .into(),
        )
    })?;
    if origin.url.starts_with("http://") && !origin.is_loopback() {
        return Err(ApiError::BadRequest("agent package download requires an HTTPS console or a loopback address".into()));
    }
    Ok(origin)
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub(super) fn prepare(
    origin: &ControlPlaneEndpoint,
    console_tls: Option<&EnrollmentTls>,
    endpoint: &ControlPlaneEndpoint,
    grpc_tls: &EnrollmentTls,
) -> Result<(PackageInfo, String), ApiError> {
    command(archive()?, origin, console_tls, endpoint, grpc_tls)
}

fn command(
    archive: &Archive,
    origin: &ControlPlaneEndpoint,
    console_tls: Option<&EnrollmentTls>,
    endpoint: &ControlPlaneEndpoint,
    grpc_tls: &EnrollmentTls,
) -> Result<(PackageInfo, String), ApiError> {
    let info = PackageInfo {
        version: archive.version,
        platform: "linux/amd64",
        sha256: archive.sha256,
        origin: origin.url.clone(),
    };
    let mut target = origin.url.clone();
    let mut connect = String::new();
    let panel_ca = console_tls.and_then(|tls| tls.server_ca_pem.as_deref());
    if let Some(tls) = console_tls.filter(|_| panel_ca.is_some()) {
        // Verify a self-signed console by its actual DNS SAN while connecting
        // to the dashboard host. The dialled IPv6 address keeps its brackets.
        if let Some(name) = &tls.server_tls_name {
            let (_, authority) = origin.url.split_once("://").unwrap();
            let (_, port) = authority.rsplit_once(':').unwrap();
            target = format!("https://{name}:{port}");
            connect = format!("{name}:{port}:{authority}");
        } else if tls.certificate_warning.is_some() {
            return Err(ApiError::BadRequest(
                "console certificate has no usable name for the download host"
                    .into(),
            ));
        } else {
            connect = "pin".into();
        }
    }
    let url = format!(
        "{target}/api/v1/agent-package/{}/linux-amd64.tar.xz",
        archive.version
    );
    // Both pins, when needed, come from the same active self-signed certificate.
    let ca = panel_ca
        .or(grpc_tls.server_ca_pem.as_deref())
        .unwrap_or_default();
    let grpc_pin = if grpc_tls.server_ca_pem.is_some() {
        "pin"
    } else {
        ""
    };
    let args = [
        archive.version,
        archive.sha256,
        &url,
        &connect,
        ca,
        &endpoint.url,
        grpc_pin,
        grpc_tls.server_tls_name.as_deref().unwrap_or_default(),
    ];
    let mut command = format!(
        "bash -c {} pingwaf",
        quote(include_str!("bootstrap.sh").trim_end())
    );
    for arg in args {
        command.push(' ');
        command.push_str(&quote(arg));
    }
    Ok((info, command))
}

#[cfg(test)]
mod tests {
    use super::super::{enrollment_tls, parse_server_url};
    use super::*;

    #[test]
    fn console_address_is_a_separate_origin() {
        for (input, expected) in [
            ("https://panel.example", "https://panel.example:443"),
            ("https://[2001:db8::1]:9080", "https://[2001:db8::1]:9080"),
            ("http://127.0.0.1", "http://127.0.0.1:80"),
            ("http://[::1]:9080", "http://[::1]:9080"),
        ] {
            assert_eq!(parse_origin(input).unwrap().url, expected);
        }
        for value in [
            "https://[:::]",
            "http://remote.example",
            "https://x/a",
            "https://user@host",
            "https://x:0",
            "https://x?a",
            "https://x\n",
        ] {
            assert!(parse_origin(value).is_err());
        }
    }

    #[cfg(not(bundled_agent))]
    #[test]
    fn plain_cargo_build_does_not_fall_back_to_a_release_feed() {
        let Err(err) = archive() else {
            panic!("unexpected package")
        };
        assert_eq!(err.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.code(), "agent.package_unavailable");
    }

    #[test]
    fn bootstrap_keeps_ipv6_console_and_grpc_routes_separate() {
        let sample = Archive {
            version: "pwlocal.147.nodepkg",
            sha256: "example",
            bytes: &[],
        };
        let panel = parse_origin("https://[2001:db8::1]:9443").unwrap();
        let grpc = parse_server_url("https://[2001:db8::2]:9999").unwrap();
        let mut pin = enrollment_tls(&panel.host, None);
        pin.server_tls_name = Some("localhost".into());
        pin.server_ca_pem = Some("public CA".into());
        let (_, cmd) =
            command(&sample, &panel, Some(&pin), &grpc, &pin).unwrap();
        assert!(cmd.contains("'localhost:9443:[2001:db8::1]:9443'"));
        assert!(cmd.contains("'https://localhost:9443/api/v1/agent-package/pwlocal.147.nodepkg/linux-amd64.tar.xz'"));
        assert!(cmd.contains("'https://[2001:db8::2]:9999' 'pin' 'localhost'"));
        assert!(cmd.contains("--api-key-stdin"));
        assert!(!cmd.contains("--api-key ") && !cmd.contains("github"));
        assert!(!cmd.contains("--insecure") && !cmd.contains("--location"));
        assert_eq!(quote("a'b $c"), "'a'\\''b $c'");
        pin.server_tls_name = None;
        assert!(command(&sample, &panel, Some(&pin), &grpc, &pin).is_err());
    }
}
