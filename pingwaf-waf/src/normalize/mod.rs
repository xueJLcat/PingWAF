//! Input normalization: URL decoding, HTML entity decoding, escape-sequence
//! decoding, path collapsing, query string and cookie parsing.
//!
//! Everything the detection stages look at flows through here first so that
//! signature matching and libinjection always see attacker-decoded payloads
//! rather than their obfuscated wire form.
//!
//! The normalized view *borrows* the request's headers and body instead of
//! copying them — the wire-format data already lives in [`RequestData`]
//! upstream, and duplicating it per request was the engine's largest
//! avoidable allocation cost.

pub mod body;
pub mod html;
pub mod path;
pub mod url;

use std::borrow::Cow;

use once_cell::sync::Lazy;

use crate::normalize::body::{decode_body, BodyInspection};
use crate::normalize::html::decode_entities;
use crate::normalize::path::normalize as normalize_path;
use crate::normalize::url::multi_decode;

/// Where a particular decoded value came from. Used for logging and for
/// per-source weight tuning in the rule engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueSource {
    QueryParam,
    Header,
    Cookie,
    Body,
    Path,
}

impl ValueSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ValueSource::QueryParam => "query",
            ValueSource::Header => "header",
            ValueSource::Cookie => "cookie",
            ValueSource::Body => "body",
            ValueSource::Path => "path",
        }
    }
}

/// A single normalized field of the request, paired with its decoded form.
#[derive(Debug, Clone)]
pub struct DecodedValue<'a> {
    pub source: ValueSource,
    /// Parameter / header / cookie name (empty for the path itself).
    pub name: Cow<'a, str>,
    /// Value after URL-decoding, entity decoding and (optionally) escape
    /// decoding. Borrowed when the wire form needed no transformation, which
    /// is the common case and avoids one String per field.
    pub decoded: Cow<'a, str>,
    /// `true` when the value is a discrete input field (query param, cookie,
    /// header, form member, JSON member) rather than an opaque body blob.
    /// Typed fields are the classic injection surface and carry full
    /// severity; bulk blobs (analytics JSON dumps, pasted HTML) often
    /// contain the same strings benignly, so the engine weights blob hits
    /// as weak signals.
    pub field: bool,
    /// Full severity despite not being a field.
    ///
    /// The blob path is chosen by the *container*, and the container is
    /// attacker-controlled: malformed JSON, a multipart part that declares
    /// `application/octet-stream`, or a payload past the form cap all land in
    /// the blob. Demoting those made "type one brace less" a bypass
    /// (2026-11-19 review, DR32-01/02). This flag marks a blob whose content
    /// is textual and was *not* fully unpacked into members — the only
    /// carrier of what the client sent — so the detectors score it normally.
    /// A blob that was parsed into members, or that is binary, keeps the weak
    /// weighting.
    pub text: bool,
}

/// Fully normalized view of an inbound HTTP request. Borrows the request's
/// headers and body; only decoded/parsed material is owned.
#[derive(Debug, Clone)]
pub struct NormalizedRequest<'a> {
    /// Uppercased method — borrowed when the wire form was already uppercase
    /// (the common case), owned otherwise.
    pub method: Cow<'a, str>,
    pub path: Cow<'a, str>,
    /// Path plus `?query`, with the path portion normalized.
    pub full_uri: String,
    /// The request's own header list, borrowed verbatim. Header lookups are
    /// ASCII case-insensitive.
    pub headers: &'a [(String, String)],
    /// Effective host resolved by the site router, or the header fallback when
    /// the caller did not supply one. HTTP/2 authority lives in the URI and is
    /// not part of the header list.
    pub host: &'a str,
    pub body: Option<&'a [u8]>,
    /// The body as text for the detectors: `Content-Encoding` undone and
    /// non-UTF-8 bytes mapped through Latin-1 instead of dropping the whole
    /// body. Borrows the wire bytes when they were already plain UTF-8.
    pub body_text: Option<Cow<'a, str>>,
    /// Whether `body_text` covers the whole body or only a prefix. The engine
    /// copies this into the verdict so a truncated/undecoded body can never
    /// look like a clean pass.
    pub body_inspection: BodyInspection,
    pub cookies: Vec<(Cow<'a, str>, Cow<'a, str>)>,
    /// Flat list of every decoded value the detectors should scan.
    pub decoded_values: Vec<DecodedValue<'a>>,
    /// Scan-surface truncations that happened while normalizing. Kept apart
    /// from `body_inspection` because a query or a form can be truncated
    /// without any body-encoding issue.
    pub truncation: Truncation,
}

/// Scan-surface truncations that happened while normalizing.
///
/// A request that fell out of the scan surface must never look like a clean
/// pass: the engine copies this into the verdict, the data plane turns it
/// into an event, and `body_stage_policy = strict` rejects it. The previous
/// shape dropped the bytes silently, which made "pad the payload past an
/// internal cap" a stable bypass (2026-11-13 audit, P1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Truncation {
    pub query_params: bool,
    pub form_params: bool,
    pub multipart_parts: bool,
    /// A single multipart part was longer than the per-value decode cap. This
    /// is a *value* truncation, not a structural one: the part list is intact,
    /// the tail of one field was not decoded. Keeping it separate matters
    /// because `multipart-parts` is the marker an operator reads as "the part
    /// list was cut" (review of 0.32.33, H1).
    pub multipart_values: bool,
    pub decoded_values: bool,
    pub value_len: bool,
    pub body_scan_cap: bool,
}

impl Truncation {
    pub fn is_empty(self) -> bool {
        !(self.query_params
            || self.form_params
            || self.multipart_parts
            || self.multipart_values
            || self.decoded_values
            || self.value_len
            || self.body_scan_cap)
    }

    /// A stable, log-friendly marker, or `None` when nothing was truncated.
    pub fn detail(self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut reasons: Vec<&str> = Vec::new();
        if self.query_params {
            reasons.push("query-params");
        }
        if self.form_params {
            reasons.push("form-params");
        }
        if self.multipart_parts {
            reasons.push("multipart-parts");
        }
        if self.multipart_values {
            reasons.push("multipart-values");
        }
        if self.decoded_values {
            reasons.push("decoded-values");
        }
        if self.value_len {
            reasons.push("value-len");
        }
        if self.body_scan_cap {
            reasons.push("body-scan-cap");
        }
        Some(format!("request=truncated({})", reasons.join(",")))
    }
}

impl NormalizedRequest<'_> {
    /// Body as text for rule evaluation. `None` only when the request had no
    /// body; a body that is binary or compressed still yields text (see
    /// [`body_text`](Self::body_text)).
    pub fn body_str(&self) -> Option<&str> {
        self.body_text.as_deref()
    }

    /// Case-insensitive header lookup; returns the first match.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Host header (falls back to `:authority` for HTTP/2 captures).
    pub fn host(&self) -> &str {
        self.host
    }

    /// User-Agent header (empty when absent).
    pub fn user_agent(&self) -> &str {
        self.header("user-agent").unwrap_or("")
    }
}

/// Headers whose value should never be inspected as user-controlled data.
/// Skipping these keeps the signature engine from firing on, e.g., the
/// `Cookie` header itself when we already inspect its parsed components.
const SKIP_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "proxy-authorization",
    "content-length",
    "transfer-encoding",
];

/// ASCII case-insensitive substring test for content-type sniffing. The
/// content type is a header value the detectors never scan, so a lowercased
/// copy per request was pure cost; `eq_ignore_ascii_case` on a sliding window
/// is allocation-free and byte-equivalent to `to_ascii_lowercase().contains()`.
fn contains_ci(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    !needle.is_empty()
        && haystack
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Decode and normalize an entire request.
///
/// `max_decode_layers` caps how many URL-decoding passes are applied to defend
/// against double / triple-encoded payloads without opening a CPU DoS.
/// `decode_escapes` additionally resolves `\xHH` / `\uHHHH` sequences — a
/// Strict-level extra pass, off by default to keep the Normal hot path lean.
#[allow(clippy::too_many_arguments)]
pub fn normalize_request<'a>(
    method: &'a str,
    raw_path: &'a str,
    raw_query: &'a str,
    headers: &'a [(String, String)],
    body: Option<&'a [u8]>,
    max_decode_layers: usize,
    decode_escapes: bool,
) -> NormalizedRequest<'a> {
    normalize_request_with_host(
        method,
        raw_path,
        raw_query,
        headers,
        body,
        max_decode_layers,
        decode_escapes,
        None,
    )
}

/// Like [`normalize_request`], but uses the host already resolved by the site
/// router. HTTP/2 requests carry their authority in the URI, not in the
/// ordinary header list, so deriving `http.host` from headers alone makes a
/// rule written against the visible site name miss.
#[allow(clippy::too_many_arguments)]
pub fn normalize_request_with_host<'a>(
    method: &'a str,
    raw_path: &'a str,
    raw_query: &'a str,
    headers: &'a [(String, String)],
    body: Option<&'a [u8]>,
    max_decode_layers: usize,
    decode_escapes: bool,
    effective_host: Option<&'a str>,
) -> NormalizedRequest<'a> {
    let decoded_path_raw = multi_decode(raw_path, max_decode_layers);
    // Path normalization is a no-op for the overwhelming majority of paths
    // (no `%`, no `//`, no dot segments, no fragment); keep the decoded form
    // borrowed instead of materializing a fresh String for it.
    let normalized_path: Cow<'a, str> = match &decoded_path_raw {
        Cow::Borrowed(raw) => match normalize_path(raw) {
            Cow::Borrowed(_) => Cow::Borrowed(*raw),
            Cow::Owned(owned) => Cow::Owned(owned),
        },
        Cow::Owned(decoded) => Cow::Owned(normalize_path(decoded).into_owned()),
    };

    let mut decoded_values = Vec::with_capacity(8);
    let mut truncation = Truncation::default();
    decoded_values.push(DecodedValue {
        source: ValueSource::Path,
        name: Cow::Borrowed(""),
        decoded: decoded_path_raw,
        field: true,
        text: true,
    });

    // Build the decoded URI in one allocation; `parse_query` appends the
    // `?k=v&…` suffix while it parses, so no intermediate Vec of pairs and no
    // second join pass exist. NOTE: the raw query is split on `&` *before*
    // decoding so that an encoded `%26` inside a value is not mistaken for a
    // separator. Each key/value is then multi-decoded inside `parse_query`.
    let mut full_uri =
        String::with_capacity(normalized_path.len() + raw_query.len() + 1);
    full_uri.push_str(&normalized_path);
    parse_query(
        raw_query,
        max_decode_layers,
        decode_escapes,
        &mut decoded_values,
        &mut truncation,
        &mut full_uri,
    );

    // The method only needs re-allocating when the wire form was not already
    // uppercase; proxy stacks hand us uppercase methods ~always.
    let method = if method.bytes().any(|b| b.is_ascii_lowercase()) {
        Cow::Owned(method.to_ascii_uppercase())
    } else {
        Cow::Borrowed(method)
    };

    let mut cookies = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            parse_cookies(
                v,
                max_decode_layers,
                decode_escapes,
                &mut cookies,
                &mut decoded_values,
            );
            continue;
        }
        if SKIP_HEADERS.iter().any(|s| k.eq_ignore_ascii_case(s)) {
            continue;
        }
        let decoded = decode_value(v, max_decode_layers, decode_escapes);
        decoded_values.push(DecodedValue {
            source: ValueSource::Header,
            name: Cow::Borrowed(k.as_str()),
            decoded,
            field: true,
            text: true,
        });
    }

    // Decoded once and reused: the same text feeds both the per-value scan
    // list built below and the rule engine's `body` operand. `Content-Encoding`
    // is undone first, and a body that is not valid UTF-8 is mapped rather
    // than skipped — see `normalize::body` for why the old early exit was an
    // evasion.
    let decoded_body = body.and_then(|bytes| decode_body(headers, bytes));
    let (body_text, body_inspection) = match decoded_body {
        Some(decoded) => (Some(decoded.text), decoded.inspection),
        None => (None, BodyInspection::Inspected),
    };
    let body_values_start = decoded_values.len();

    if let Some(text) = body_text.as_deref() {
        // Bound the parse/scan surface independently of the decompression
        // cap: parsing a 1 MiB form into values costs far more than the
        // request's wire size, and the excess would only be dropped by the
        // per-value cap afterwards. The prefix is still scanned; the engine
        // marks the request truncated so the data plane can reject it.
        let text = if text.len() > MAX_SCAN_BODY_BYTES {
            let mut end = MAX_SCAN_BODY_BYTES;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            truncation.body_scan_cap = true;
            &text[..end]
        } else {
            text
        };
        // Form-encoded bodies are split into parameters so each value is
        // inspected separately; anything else is scanned as a single blob.
        let content_type = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .unwrap_or_default();
        if contains_ci(content_type, "multipart/form-data") {
            // Boundaries are case-sensitive, so the parser takes the original
            // header value rather than the lower-cased copy. Textual parts
            // become typed fields; without that the whole body stayed one
            // `field: false` blob and a single SQLi/XSS hit only scored 2.
            let mut uncovered_part = false;
            if let Some(boundary) = multipart_boundary(content_type) {
                let delimiter = format!("--{boundary}");
                let mut parts = text.split(&delimiter);
                // A part we cannot read as text is not "covered" by a typed
                // member: its bytes only exist in the blob below, so the blob
                // must score normally when it is textual. Skipping the part
                // used to make `Content-Type: application/octet-stream` a way
                // to hide a payload from the field-level detectors.
                for part in parts.by_ref().take(MAX_MULTIPART_PARTS) {
                    let part = part.strip_prefix("\r\n").unwrap_or(part);
                    if part.is_empty() || part.starts_with("--") {
                        continue;
                    }
                    let Some((head, content)) = part
                        .split_once("\r\n\r\n")
                        .or_else(|| part.split_once("\n\n"))
                    else {
                        continue;
                    };
                    let head_lower = head.to_ascii_lowercase();
                    // File parts are bytes, not form input: the blob below
                    // still scans them.
                    if head_lower.contains("filename=") {
                        // A file the operator uploaded is not a typed form
                        // field: keep the weak weighting so uploading a SQL
                        // dump, an access log or an ASCII-heavy PDF does not
                        // block on strings those files legitimately contain.
                        continue;
                    }
                    if head_lower.contains("content-type:")
                        && !head_lower.contains("text/")
                        && !head_lower.contains("json")
                        && !head_lower.contains("xml")
                    {
                        uncovered_part = true;
                        continue;
                    }
                    let content =
                        content.strip_suffix("\r\n").unwrap_or(content);
                    let content = content.strip_suffix('\n').unwrap_or(content);
                    // Bound the decode work per part as well: the global
                    // truncation below caps the scan surface, but decoding a
                    // 100 MB textual part first would already have cost the
                    // memory. A long tail is a binary upload, not form input.
                    let content = if content.len() > MAX_DECODED_VALUE_LEN {
                        let mut end = MAX_DECODED_VALUE_LEN;
                        while end > 0 && !content.is_char_boundary(end) {
                            end -= 1;
                        }
                        // The tail of this part was not decoded into a member;
                        // the blob below is the only place it is scanned. It is
                        // a value-level cut, not a structural one.
                        truncation.multipart_values = true;
                        &content[..end]
                    } else {
                        content
                    };
                    decoded_values.push(DecodedValue {
                        source: ValueSource::Body,
                        name: Cow::Owned(multipart_part_name(head)),
                        // Owned: the part slices borrow the temporarily
                        // decompressed body, which is moved into the result
                        // further down.
                        decoded: Cow::Owned(
                            decode_value_form(
                                content,
                                max_decode_layers,
                                decode_escapes,
                            )
                            .into_owned(),
                        ),
                        field: true,
                        text: true,
                    });
                }
                if parts.next().is_some() {
                    truncation.multipart_parts = true;
                }
            }
            // Keep the raw body as a blob too: file parts are not form
            // fields, and the blob scan still covers them. When the parts
            // were fully unpacked the members carry the payload, so the blob
            // stays weak; a truncated part surface means the blob is the only
            // carrier and must score normally.
            let decoded = decode_value(text, max_decode_layers, decode_escapes);
            let blob = decoded.into_owned();
            let full = (truncation.multipart_parts
                || truncation.multipart_values
                || uncovered_part)
                && looks_textual(&blob);
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(blob),
                field: false,
                text: full,
            });
        } else if contains_ci(content_type, "application/x-www-form-urlencoded")
        {
            parse_form_body(
                text,
                max_decode_layers,
                decode_escapes,
                &mut decoded_values,
                &mut truncation,
            );
            // Keep the raw body as a blob too, matching multipart/JSON: a
            // payload that a per-value cap cut off is still covered by the
            // linear blob scan. A truncated form surface leaves the tail in
            // this blob only, so it scores normally instead of as a weak
            // signal (DR32-02: parameter 513 used to be a free bypass).
            let decoded = decode_value(text, max_decode_layers, decode_escapes);
            let blob = decoded.into_owned();
            let full = truncation.form_params && looks_textual(&blob);
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(blob),
                field: false,
                text: full,
            });
        } else if contains_ci(content_type, "json") || looks_like_json(text) {
            // Structured bodies: keep the raw blob (bulk content can be
            // benign), then add every string member as a *field* so the
            // detectors see typed inputs — with JSON escape handling
            // (`\u003c`) resolved by the parser itself.
            let decoded = decode_value(text, max_decode_layers, decode_escapes);
            let blob = decoded.into_owned();
            let blob_index = decoded_values.len();
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(blob),
                field: false,
                text: false,
            });
            let before = decoded_values.len();
            let members_truncated = unpack_json(
                text,
                max_decode_layers,
                decode_escapes,
                &mut decoded_values,
            );
            // A body the parser could not unpack (or could only partly
            // unpack) has no members to carry the payload: the blob is the
            // request. This is the DR32-01 shape — one missing brace used to
            // turn a blocked statement into a 2-point weak signal.
            if decoded_values.len() == before || members_truncated {
                if let Some(blob) = decoded_values.get_mut(blob_index) {
                    blob.text = looks_textual(&blob.decoded);
                }
            }
        } else {
            // No container to unpack: whatever the client sent is the input.
            let decoded = decode_value(text, max_decode_layers, decode_escapes);
            let blob = decoded.into_owned();
            let full = looks_textual(&blob);
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(blob),
                field: false,
                text: full,
            });
        }
    }

    // Body values may borrow `body_text`, which is a local Cow (and may be
    // owned after decompression). Copy only the borrowed body entries before
    // moving `body_text` into the returned struct; query/header/path values
    // keep their zero-copy borrows.
    for value in &mut decoded_values[body_values_start..] {
        let owned = match &value.decoded {
            Cow::Borrowed(text) => Some(text.to_string()),
            Cow::Owned(_) => None,
        };
        if let Some(text) = owned {
            value.decoded = Cow::Owned(text);
        }
    }

    expand_base64(&mut decoded_values, max_decode_layers, decode_escapes);
    expand_b64_substrings(&mut decoded_values, decode_escapes);

    // Bound the total scan surface, not just individual parser inputs. A
    // 64 KiB query or a base64-expanded form can otherwise create thousands of
    // values (and thousands of AC/regex passes) from one small request.
    if decoded_values.len() > MAX_DECODED_VALUES {
        truncation.decoded_values = true;
        decoded_values.truncate(MAX_DECODED_VALUES);
    }
    for value in &mut decoded_values {
        if value.decoded.len() > MAX_DECODED_VALUE_LEN {
            truncation.value_len = true;
            let mut end = MAX_DECODED_VALUE_LEN;
            while end > 0 && !value.decoded.is_char_boundary(end) {
                end -= 1;
            }
            // Truncate an owned buffer in place (the large body blobs are
            // owned) and re-slice a borrowed one; the old shape always
            // allocated a second copy while the original was still alive.
            let truncated: Option<&'a str> = match &value.decoded {
                Cow::Borrowed(borrowed) => {
                    let borrowed: &'a str = borrowed;
                    Some(&borrowed[..end])
                },
                Cow::Owned(_) => None,
            };
            match truncated {
                Some(borrowed) => value.decoded = Cow::Borrowed(borrowed),
                None => {
                    if let Cow::Owned(owned) = &mut value.decoded {
                        owned.truncate(end);
                    }
                },
            }
        }
    }

    let host = effective_host
        .filter(|host| !host.is_empty())
        .or_else(|| {
            headers
                .iter()
                .find(|(name, _)| {
                    name.eq_ignore_ascii_case("host")
                        || name.eq_ignore_ascii_case(":authority")
                })
                .map(|(_, value)| value.as_str())
        })
        .unwrap_or("");

    NormalizedRequest {
        method,
        path: normalized_path,
        full_uri,
        headers,
        host,
        body,
        body_text,
        body_inspection,
        cookies,
        decoded_values,
        truncation,
    }
}

/// Canonical path used for scope and exemption matching.
///
/// Decoding and dot-segment resolution only run when the raw path could hide
/// a different path (`%`, `..`, `//`, `/.`), so the common case stays an
/// allocation-free borrow. `None` means the path cannot be scoped safely (a
/// fragment or matrix-parameter smuggling) and callers must not match it
/// against a scope. This is the one implementation shared by path exceptions,
/// the WAF scope filter and the challenge exemption list; the raw-path prefix
/// comparison they used to have let `/api/../admin` match `/api/*` while the
/// origin resolved it to `/admin` (2026-11-13 audit, P1).
pub fn canonical_scope_path(path: &str) -> Option<Cow<'_, str>> {
    if path.contains('#') || path.contains("..;") {
        return None;
    }
    if !(path.contains('%')
        || path.contains("..")
        || path.contains("//")
        || path.contains("/."))
    {
        return Some(Cow::Borrowed(path));
    }
    // Keep this in lock-step with the engine's default decode depth. A site
    // configured for more layers may see a more-decoded path in the engine;
    // the conservative safe reading is to scope what three layers expose.
    let decoded = url::multi_decode(path, 3);
    Some(Cow::Owned(path::normalize(&decoded).into_owned()))
}

/// Run URL multi-decoding plus HTML entity decoding, returning a stable form
/// safe for signature matching. With `decode_escapes`, `\xHH` / `\uHHHH`
/// sequences are resolved as well.
pub fn decode_value<'a>(
    input: &'a str,
    max_decode_layers: usize,
    decode_escapes: bool,
) -> Cow<'a, str> {
    let url_decoded = multi_decode(input, max_decode_layers);
    // `decode_entities` copies whenever the value contains `&`; only do that
    // when an entity actually decodes (URLs in Referer headers, form-encoded
    // bodies and JSON strings all contain bare `&`).
    let out = if url_decoded.contains('&')
        && html::has_decodable_entity(&url_decoded)
    {
        Cow::Owned(decode_entities(&url_decoded))
    } else {
        url_decoded
    };
    // Escape resolution is only meaningful when a marker is present. The
    // previous shape wrapped `decode_escapes_owned` in `Cow::Owned`
    // unconditionally, which allocated and copied the whole value for every
    // Strict-level request even when nothing changed — the very fast path
    // `decode_escapes` exists for was thrown away one layer up.
    let out = if decode_escapes && has_escape_marker(&out) {
        Cow::Owned(decode_escapes_owned(&out))
    } else {
        out
    };
    // Escape resolution can expose a fresh percent layer (`\u0025\u0032\u0035`
    // → `%25`) that the pre-escape multi_decode never saw; re-run the bounded
    // percent pass so the innermost form is readable to the detectors.
    if out.contains('%') && url::has_percent_escape(&out) {
        Cow::Owned(multi_decode(&out, max_decode_layers).into_owned())
    } else {
        out
    }
}

/// `decode_value` with form-encoding semantics: a bare `+` means space, the
/// way every mainstream runtime (nginx, PHP, Tomcat, …) parses query strings
/// and `application/x-www-form-urlencoded` bodies. Without it a payload like
/// `' OR 1=1--` sent as `%27+OR+1%3D1--` keeps its `+` separators and every
/// whitespace-sensitive detector (fingerprinting, regexes) sees one token and
/// walks past. Literal `+` stays reachable via `%2B`, and header / cookie /
/// path values use plain [`decode_value`] because there `+` is a literal.
fn decode_value_form<'a>(
    input: &'a str,
    max_decode_layers: usize,
    decode_escapes: bool,
) -> Cow<'a, str> {
    if input.contains('+') {
        return Cow::Owned(
            decode_value(
                &input.replace('+', " "),
                max_decode_layers,
                decode_escapes,
            )
            .into_owned(),
        );
    }
    decode_value(input, max_decode_layers, decode_escapes)
}

/// `true` when `input` carries a `\xHH` / `\uHHHH` escape marker. Shared by
/// [`decode_escapes`] (its fast path) and [`decode_value`] (so the Strict
/// level can skip the owned copy when no marker is present).
fn has_escape_marker(input: &str) -> bool {
    input.contains("\\x")
        || input.contains("\\X")
        || input.contains("\\u")
        || input.contains("\\U")
}

/// Resolve `\xHH` and `\uHHHH` escape sequences. Returns the input untouched
/// (borrowed) when it contains no escape marker, so the Normal-level path
/// never allocates for this.
pub fn decode_escapes(input: &str) -> Cow<'_, str> {
    if !has_escape_marker(input) {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b'x' | b'X' | b'u' | b'U')
        {
            let width = if matches!(bytes[i + 1], b'x' | b'X') {
                2
            } else {
                4
            };
            let hex_end = (i + 2 + width).min(bytes.len());
            if hex_end == i + 2 + width
                && bytes[i + 2..hex_end].iter().all(|b| b.is_ascii_hexdigit())
            {
                let n = u32::from_str_radix(&input[i + 2..hex_end], 16)
                    .unwrap_or(0);
                if let Some(c) = char::from_u32(n) {
                    out.push(c);
                    i = hex_end;
                    continue;
                }
            }
        }
        // Copy one full UTF-8 scalar (not one byte) so multi-byte sequences
        // pass through verbatim.
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&input[i..i + ch_len]);
        i += ch_len;
    }
    Cow::Owned(out)
}

fn decode_escapes_owned(input: &str) -> String {
    match decode_escapes(input) {
        Cow::Borrowed(s) => s.to_string(),
        Cow::Owned(s) => s,
    }
}

/// Split a query string on `&` and decode each key/value pair, pushing
/// every value into `decoded_values` for downstream scanning and appending
/// the decoded `?k=v&…` suffix to `full_uri` as it goes.
fn parse_query<'a>(
    query: &'a str,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'a>>,
    truncation: &mut Truncation,
    full_uri: &mut String,
) {
    if query.is_empty() {
        return;
    }
    let mut first = true;
    // Split on `&` only. `;` is *not* treated as a separator: doing so would
    // cut classic command-injection payloads (`cmd=;cat /etc/passwd`) into an
    // empty value plus a name-only fragment, hiding the attack from the
    // detectors.
    // `splitn(cap + 1)` keeps the unparsed remainder as the last slice, so
    // the tail can be scanned without collecting (or re-joining) it.
    let mut pairs = query.splitn(MAX_QUERY_PARAMS + 1, '&');
    for _ in 0..MAX_QUERY_PARAMS {
        let Some(pair) = pairs.next() else {
            break;
        };
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        // The key runs the full value chain (percent + entity + escape
        // resolution): `\u0025\u0032\u0035…` keys and `redirect:%24%7B…` keys
        // are the same onion as values, just glued into the name position.
        let key_decoded =
            decode_value_form(k, max_decode_layers, decode_escapes);
        let val_decoded =
            decode_value_form(v, max_decode_layers, decode_escapes);
        // Preserve the old `format!("{key}={value}")` shape, including
        // `flag=` for a bare flag; rules may match on the `=`.
        full_uri.push(if first { '?' } else { '&' });
        first = false;
        full_uri.push_str(&key_decoded);
        full_uri.push('=');
        full_uri.push_str(&val_decoded);
        // A query value that is itself serialized JSON (`?id={"id":"…"}`) is
        // unpacked in place, same as form fields — the container shape hides
        // the member payloads from every detector otherwise.
        let mut nested_truncated = false;
        if !val_decoded.is_empty()
            && unpack_string_json(
                &val_decoded,
                0,
                &key_decoded,
                max_decode_layers,
                decode_escapes,
                decoded_values,
                &mut nested_truncated,
            )
        {
            continue;
        }
        // The key itself is request input too: `?redirect:%24%7B%23a%3D%23…`
        // carries the whole OGNL payload in an *encoded* key with an empty
        // value, invisible to the detectors unless the key joins the scan
        // surface. Bounded so a pathological word-list key cannot mirror a
        // value-sized blob; 1KB still covers the transport-wrapped SQLi keys
        // observed in the wild (a 564B key once slipped past the 512 gate).
        if !key_decoded.is_empty() && key_decoded.len() <= 1024 {
            decoded_values.push(DecodedValue {
                source: ValueSource::QueryParam,
                name: Cow::Borrowed(""),
                decoded: key_decoded.clone(),
                field: true,
                text: true,
            });
        }
        decoded_values.push(DecodedValue {
            source: ValueSource::QueryParam,
            name: key_decoded,
            decoded: val_decoded,
            field: true,
            text: true,
        });
    }
    if let Some(tail) = pairs.next() {
        // The tail past the parameter cap is still request input: scan it as
        // one blob instead of dropping it. Decode it like any other value —
        // the raw form would hide a percent-encoded payload from the
        // detectors (2026-11-13 audit follow-up).
        truncation.query_params = true;
        decoded_values.push(DecodedValue {
            source: ValueSource::QueryParam,
            name: Cow::Borrowed(""),
            decoded: Cow::Owned(
                decode_value_form(tail, max_decode_layers, decode_escapes)
                    .into_owned(),
            ),
            field: false,
            // Query values never reach the weak branch (`source` is not
            // `Body`), so this flag is inert here; `false` keeps it honest.
            text: false,
        });
    }
}

/// The `boundary` parameter of a `multipart/form-data` content type.
fn multipart_boundary(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|param| {
        let (name, value) = param.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("boundary") {
            return None;
        }
        let value = value.trim().trim_matches('"');
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// The `name` attribute of a part's `Content-Disposition` header.
fn multipart_part_name(head: &str) -> String {
    for line in head.lines() {
        let lower = line.to_ascii_lowercase();
        let Some(pos) = lower.find("name=") else {
            continue;
        };
        let rest = line[pos + 5..].trim_start();
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        let end = rest.find('"').unwrap_or(rest.len());
        return rest[..end].to_string();
    }
    String::new()
}

/// Parse a `application/x-www-form-urlencoded` body. Same shape as
/// [`parse_query`] but tags every value with [`ValueSource::Body`] so the
/// engine can weight body hits differently from query-string hits.
fn parse_form_body(
    body: &str,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'_>>,
    truncation: &mut Truncation,
) {
    if body.is_empty() {
        return;
    }
    // See `parse_query` — `;` must stay part of the value. Parsing stops at
    // the parameter cap so a compressed form cannot expand into hundreds of
    // thousands of allocations; the unparsed tail is scanned as one blob.
    let mut pairs = body.splitn(MAX_FORM_PARAMS + 1, '&');
    for _ in 0..MAX_FORM_PARAMS {
        let Some(pair) = pairs.next() else {
            break;
        };
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        // Same full-chain key decode as `parse_query`: percent + entity +
        // escape resolution, so `\u00…`/`%25…` onions glued into the name
        // position are readable.
        let key_decoded =
            decode_value_form(k, max_decode_layers, decode_escapes);
        let val_decoded =
            decode_value_form(v, max_decode_layers, decode_escapes);
        // A form field whose value is itself serialized JSON (APIs that
        // embed `param={"add":5,"delete":0}`) is unpacked in place — the
        // `"key":value` container shape trips libinjection's quote-keyword
        // fingerprint on completely benign payloads.
        let mut nested_truncated = false;
        if !val_decoded.is_empty()
            && unpack_string_json(
                &val_decoded,
                0,
                &key_decoded,
                max_decode_layers,
                decode_escapes,
                decoded_values,
                &mut nested_truncated,
            )
        {
            if nested_truncated {
                truncation.form_params = true;
            }
            continue;
        }
        // Mirror the query-side key scan surface (1KB bound) — form keys are
        // request input too (`ip[0 or updatexml(…)%23]=x`).
        if !key_decoded.is_empty() && key_decoded.len() <= 1024 {
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(key_decoded.to_string()),
                field: true,
                text: true,
            });
        }
        decoded_values.push(DecodedValue {
            source: ValueSource::Body,
            name: Cow::Owned(key_decoded.into_owned()),
            decoded: Cow::Owned(val_decoded.into_owned()),
            field: true,
            text: true,
        });
    }
    if let Some(tail) = pairs.next() {
        truncation.form_params = true;
        decoded_values.push(DecodedValue {
            source: ValueSource::Body,
            name: Cow::Borrowed(""),
            decoded: Cow::Owned(
                decode_value_form(tail, max_decode_layers, decode_escapes)
                    .into_owned(),
            ),
            field: false,
            // Form pairs past the cap: nothing else carries them.
            text: true,
        });
    }
}

/// Whether a decoded blob is text a client could have typed.
///
/// Binary uploads decode (lossily) into replacement characters and control
/// bytes; an injection typed into a body does not. This is what keeps the
/// weak weighting for genuine file uploads while a textual payload that the
/// container hid from the parser scores normally.
fn looks_textual(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut total = 0usize;
    let mut control = 0usize;
    for ch in value.chars() {
        total += 1;
        if ch == '\u{FFFD}'
            || (ch.is_control() && ch != '\t' && ch != '\n' && ch != '\r')
        {
            control += 1;
        }
    }
    control * 20 <= total
}

/// Upper bounds that keep JSON unpacking a bounded operation regardless of
/// what the client sends: recursion depth, per-value byte length and the
/// total number of extracted members. The depth budget covers a nested
/// serialized-JSON string (telemetry beacons embed JSON-in-JSON three to
/// four levels deep), so the walk may descend into a string member's own
/// object tree as well.
const JSON_MAX_DEPTH: usize = 6;
const JSON_MAX_VALUE_LEN: usize = 4096;
const JSON_MAX_VALUES: usize = 64;

/// Hard caps for the query/decoded scan surface. These are deliberately
/// independent of the wire body cap: one 64 KiB query can otherwise expand
/// into thousands of independently scanned values.
const MAX_QUERY_PARAMS: usize = 256;
/// Form parameters parsed per request. Parsing stops here instead of parsing
/// a 1 MiB body into hundreds of thousands of values and truncating after
/// the fact (2026-11-13 audit, P1: 1.5 KiB of gzip expanded to ~80 MB).
const MAX_FORM_PARAMS: usize = 512;
const MAX_DECODED_VALUES: usize = 2048;
const MAX_DECODED_VALUE_LEN: usize = 8 * 1024;
const MAX_MULTIPART_PARTS: usize = 64;
/// Parse/scan surface for one body. Staging caps the wire bytes at 64 KiB by
/// default; this bounds the decompressed form so parsing work stays
/// proportional to a request a normal client sends.
const MAX_SCAN_BODY_BYTES: usize = 256 * 1024;

/// A JSON-looking body: JSON content type or an object/array opening brace
/// after leading whitespace. The sniff only *enables* the parse — a parse
/// failure falls back to blob-only scanning.
fn looks_like_json(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with('{') || trimmed.starts_with('[')
}

/// Recursively extract string members of a JSON body as typed fields. The
/// parser resolves JSON escape sequences (`\u003c`, `\/`) for us, closing
/// the escape-obfuscation gap without turning on the Strict escape pass.
/// Bounded by [`JSON_MAX_DEPTH`], [`JSON_MAX_VALUE_LEN`] and
/// [`JSON_MAX_VALUES`]; a parse failure simply yields nothing.
fn unpack_json<'a>(
    body: &str,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'a>>,
) -> bool {
    if body.len() > JSON_MAX_VALUE_LEN * 64 {
        return true;
    }
    let Ok(root) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    let mut count = 0usize;
    let mut truncated = false;
    walk_json(
        &root,
        0,
        String::new(),
        max_decode_layers,
        decode_escapes,
        decoded_values,
        &mut count,
        &mut truncated,
    );
    truncated
}

/// Parse a string value that is itself serialized JSON and unpack its
/// members into `decoded_values` under `path`. Returns `true` when the value
/// was replaced by its unpacked members — the caller must then *not* push
/// the container string itself (the `"key":value` shape trips libinjection's
/// quote-keyword fingerprint on benign structured payloads). Depth shares
/// the [`JSON_MAX_DEPTH`] budget of the surrounding walk.
fn unpack_string_json<'a>(
    s: &str,
    depth: usize,
    path: &str,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'a>>,
    truncated: &mut bool,
) -> bool {
    if depth >= JSON_MAX_DEPTH || s.is_empty() || s.len() > JSON_MAX_VALUE_LEN {
        return false;
    }
    // A quoting wrapper around the payload (`id='{"id":"…"}'` in a query —
    // a SQL/string-concatenation artifact the backend still strips before
    // parsing) must not hide the members. One shell layer, matching quotes.
    let stripped = s.trim();
    let stripped = {
        let bytes = stripped.as_bytes();
        if bytes.len() >= 2
            && (bytes[0] == b'\'' || bytes[0] == b'"')
            && bytes[bytes.len() - 1] == bytes[0]
        {
            &stripped[1..stripped.len() - 1]
        } else {
            stripped
        }
    };
    if !looks_like_json(stripped) {
        return false;
    }
    let Ok(nested) = serde_json::from_str::<serde_json::Value>(stripped) else {
        return false;
    };
    let before = decoded_values.len();
    let mut count = 0usize;
    // The nested walk shares the caller's truncation flag: a member hidden by
    // the budget inside a serialized-JSON string is just as unextracted as one
    // at the top level, and the container is replaced either way.
    walk_json(
        &nested,
        depth + 1,
        path.to_string(),
        max_decode_layers,
        decode_escapes,
        decoded_values,
        &mut count,
        truncated,
    );
    // Replace the container only when members were actually extracted —
    // a value the depth budget rejected stays put rather than vanishing.
    decoded_values.len() > before
}

/// Upper bounds for the base64 value-unwrapping pass: nesting depth (a value
/// that is base64 of base64 of a payload) and the byte size above which a
/// value is bulk content, not a transport-wrapped parameter. 16KB covers the
/// transport-wrapped XML/JSON attack bodies observed in the wild (a 5KB wire
/// value carrying an OGNL `#context.get` payload in `\u`-escaped JSON used to
/// fall between this gate and every detector); the charset + printability
/// gates inside `b64_decode_value` remain the real quality filter.
const B64_MAX_DEPTH: usize = 2;
const B64_MAX_VALUE_LEN: usize = 16384;

/// Expand values whose entire content is base64 (`eyJpZCI6IjEgYW5kIDE9MiJ9`
/// is `{"id":"1 and 1=2"}`): whole payloads get wrapped in a transport
/// encoding the backend is known to unwrap, and no detector can see through
/// it from the wire form. For every discrete field that decodes as base64
/// into printable text an additional decoded value (`<name>.b64`) is pushed
/// and scanned like any other field — including a JSON unpack when the
/// decoded text is structured, and one URL-decode when it carries `%`
/// escapes. Values that decode to non-text (hashes, binary tokens) stay
/// untouched. Bounded by [`B64_MAX_DEPTH`] and [`B64_MAX_VALUE_LEN`].
fn expand_base64<'a>(
    decoded_values: &mut Vec<DecodedValue<'a>>,
    max_decode_layers: usize,
    decode_escapes: bool,
) {
    let mut layer_start = 0usize;
    let mut layer_end = decoded_values.len();
    let mut depth = 0usize;
    while layer_start < layer_end && depth < B64_MAX_DEPTH {
        // Snapshot only the indices: expanding pushes into the same vector,
        // and cloning `name`/`decoded` here copied every owned body value
        // (up to 16KB each) just to read it once.
        let layer: Vec<usize> = (layer_start..layer_end)
            .filter(|&index| {
                let v = &decoded_values[index];
                v.field
                    && v.decoded.len() >= 10
                    && v.decoded.len() <= B64_MAX_VALUE_LEN
                    && v.decoded.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || b == b'+'
                            || b == b'/'
                            || b == b'='
                    })
            })
            .collect();
        for index in layer {
            // 10B floor: `MSBhbmQgMT0y` (`1 and 1=2`, 12B) rides inside JSON
            // members and falls between the old 16B gate and the 12B core
            // gate inside `b64_decode_value`. The charset + printability
            // gates there remain the real quality filter; this length check
            // only bounds work.
            let value = &decoded_values[index].decoded;
            if value.len() < 10 || value.len() > B64_MAX_VALUE_LEN {
                continue;
            }
            let Some(mut decoded) = b64_decode_value(value) else {
                continue;
            };
            // Transport-wrapped payloads often carry a second obfuscation
            // layer inside (`\u0074…` JavaScript/Java escapes); the decoded
            // value is already a deliberately encoded surface, so the escape
            // pass runs regardless of level.
            if decoded.contains("\\u") || decoded.contains("\\x") {
                decoded = decode_escapes_owned(&decoded);
            }
            if decoded.contains('%') || decoded.contains("&#") {
                decoded =
                    decode_value(&decoded, max_decode_layers, decode_escapes)
                        .into_owned();
            }
            if decoded.is_empty() || decoded.len() > B64_MAX_VALUE_LEN {
                continue;
            }
            // Transport padding smuggles bare control characters past the
            // 90% printability gate (stray NUL between `OR` and the block
            // comment, lone CR): every SQL keyword lexer downstream loses
            // the token (`or\0` is not `\bor\b`). Replace them with spaces —
            // same trade as the JSON control-char retry below, spaces keep
            // token boundaries a delete would glue away.
            if decoded.chars().any(|c| {
                c.is_ascii_control() && c != '\t' && c != '\n' && c != '\r'
            }) {
                decoded = decoded
                    .chars()
                    .map(|c| {
                        if c.is_ascii_control()
                            && c != '\t'
                            && c != '\n'
                            && c != '\r'
                        {
                            ' '
                        } else {
                            c
                        }
                    })
                    .collect();
            }
            let source = decoded_values[index].source;
            let name = Cow::Owned(if decoded_values[index].name.is_empty() {
                "b64".to_string()
            } else {
                format!("{}.b64", decoded_values[index].name)
            });
            // The decoded value becomes a field, so a cut inside it is not a
            // blob-coverage question; the scratch flag is discarded.
            let mut ignored_truncation = false;
            if looks_like_json(&decoded)
                && unpack_string_json(
                    &decoded,
                    0,
                    &name,
                    max_decode_layers,
                    decode_escapes,
                    decoded_values,
                    &mut ignored_truncation,
                )
            {
                continue;
            }
            // Obfuscated transports sometimes carry bare control characters
            // in JSON structure positions (stray CR between key and colon,
            // NUL before the closing brace) — a strict parse refuses those,
            // so replace them with spaces and retry once. Space keeps the
            // token boundaries a plain delete would glue away (`droP\n1`
            // must not become `droP1`).
            if looks_like_json(&decoded) {
                let had_control = decoded.chars().any(|c| c.is_ascii_control());
                if had_control {
                    let stripped: String = decoded
                        .chars()
                        .map(|c| if c.is_ascii_control() { ' ' } else { c })
                        .collect();
                    if unpack_string_json(
                        &stripped,
                        0,
                        &name,
                        max_decode_layers,
                        decode_escapes,
                        decoded_values,
                        &mut ignored_truncation,
                    ) {
                        continue;
                    }
                }
            }
            decoded_values.push(DecodedValue {
                source,
                name,
                decoded: Cow::Owned(decoded),
                field: true,
                text: true,
            });
        }
        layer_start = layer_end;
        layer_end = decoded_values.len();
        depth += 1;
    }
}

/// Quoted-run b64 extraction. Some transports hide the payload inside a
/// larger text surface (a JSON array of `\uXXXX`-escaped strings, a quoted
/// member in a form field): the whole value is not base64 so
/// [`expand_base64`] skips it, but the classic b64 run sits inside string
/// quotes after the escape pass. Require the run to open and close inside
/// matching string quotes — UA tokens and header blobs never do — and let
/// the charset + printability gates inside [`b64_decode_value`] reject hex
/// hashes and camelCase words. Strict-only: the escape pass that exposes
/// these runs does not run below Strict.
fn expand_b64_substrings<'a>(
    decoded_values: &mut Vec<DecodedValue<'a>>,
    strict: bool,
) {
    if !strict {
        return;
    }
    let layer: Vec<usize> = (0..decoded_values.len())
        .filter(|&index| {
            let v = &decoded_values[index];
            v.field
                && !v.name.contains(".b64")
                && v.decoded.len() >= 16
                && (v.decoded.contains('"') || v.decoded.contains('\''))
        })
        .collect();
    for index in layer {
        // Collect the decoded runs first: `decoded_values` cannot be pushed
        // to while `value` is borrowed, and the old snapshot copied every
        // candidate value just to work around that.
        let mut runs: Vec<String> = Vec::new();
        {
            let value = &decoded_values[index].decoded;
            let bytes = value.as_bytes();
            let mut i = 0usize;
            while i + 1 < bytes.len() && runs.len() < 4 {
                // Run must open right behind a string quote. Single quotes
                // count too: SQL/Python string literals carry payloads the
                // same way (`{'id': 'MCcgfHwg…='}` unwraps to a
                // UNION/tautology chain), and the white corpus's only
                // single-quoted runs are camelCase API names that the
                // printability gate inside [`b64_decode_value`] rejects
                // after decoding.
                if bytes[i] != b'"' && bytes[i] != b'\'' {
                    i += 1;
                    continue;
                }
                let quote = bytes[i];
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'+'
                        || bytes[end] == b'/'
                        || bytes[end] == b'=')
                {
                    end += 1;
                }
                let run_len = end - start;
                // Close straight into the matching quote; padding may
                // precede it.
                if run_len >= 16 && end < bytes.len() && bytes[end] == quote {
                    if let Some(decoded) = b64_decode_value(&value[start..end])
                    {
                        runs.push(decoded);
                    }
                    i = end + 1;
                } else {
                    i = end.max(start + 1);
                }
            }
        }
        let source = decoded_values[index].source;
        for decoded in runs {
            let name = Cow::Owned(if decoded_values[index].name.is_empty() {
                "b64q".to_string()
            } else {
                format!("{}.b64q", decoded_values[index].name)
            });
            decoded_values.push(DecodedValue {
                source,
                name,
                decoded: Cow::Owned(decoded),
                field: true,
                text: true,
            });
        }
    }
}

/// Decode a value that is *entirely* base64 into text. `None` when the value
/// carries anything outside the base64 alphabet (data URIs, signed tokens,
/// hex hashes decode to binary and fail the printability gate anyway).
/// Lenient decode engine: the stock STANDARD engine rejects non-canonical
/// trailing bits, but mainstream server decoders (python `binascii`, Java
/// `util.Base64` without strict flags) accept them — a payload wrapped by
/// such an encoder (`…S0` ending in a symbol whose low bits are nonzero)
/// decodes on the backend while the WAF's `b64_decode_value` returned None,
/// hiding the whole transport layer. The charset and printability gates
/// around the decode are the quality filter; trailing-bit leniency only
/// widens what reaches them.
static B64_ENGINE: Lazy<base64::engine::general_purpose::GeneralPurpose> =
    Lazy::new(|| {
        use base64::engine::GeneralPurposeConfig as Cfg;
        base64::engine::general_purpose::GeneralPurpose::new(
            &base64::alphabet::STANDARD,
            Cfg::new().with_decode_allow_trailing_bits(true),
        )
    });

fn b64_decode_value(s: &str) -> Option<String> {
    use base64::Engine as _;
    if !s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
    }) {
        return None;
    }
    let core = s.trim_end_matches('=');
    if core.len() < 12 {
        return None;
    }
    let pad = (4 - core.len() % 4) % 4;
    if pad == 3 {
        return None;
    }
    let mut buf = String::with_capacity(core.len() + pad);
    buf.push_str(core);
    for _ in 0..pad {
        buf.push('=');
    }
    let raw = B64_ENGINE.decode(buf.as_bytes()).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let printable = text
        .bytes()
        .filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    if printable * 10 < text.len() * 9 {
        return None;
    }
    Some(text)
}

#[allow(clippy::too_many_arguments)]
fn walk_json<'a>(
    value: &serde_json::Value,
    depth: usize,
    path: String,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'a>>,
    count: &mut usize,
    truncated: &mut bool,
) {
    if *count >= JSON_MAX_VALUES {
        // Members past the extraction budget are not in the field set; the
        // blob is the only place their bytes are scanned, so the caller must
        // know the extraction was partial (2026-11-19 review, M2).
        *truncated = true;
        return;
    }
    match value {
        serde_json::Value::String(s) => {
            if s.is_empty() {
                return;
            }
            if s.len() > JSON_MAX_VALUE_LEN {
                *truncated = true;
                return;
            }
            // A string member that is itself serialized JSON (nested
            // telemetry payloads, icons, embedded config blobs) is unpacked
            // in place instead of being scanned as a container — see
            // [`unpack_string_json`].
            if unpack_string_json(
                s,
                depth,
                &path,
                max_decode_layers,
                decode_escapes,
                decoded_values,
                truncated,
            ) {
                *count += 1;
                return;
            }
            let decoded = decode_value(s, max_decode_layers, decode_escapes);
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Owned(path),
                decoded: Cow::Owned(decoded.into_owned()),
                field: true,
                text: true,
            });
            *count += 1;
        },
        serde_json::Value::Array(items) => {
            if depth >= JSON_MAX_DEPTH {
                *truncated = true;
                return;
            }
            for (i, item) in items.iter().enumerate() {
                walk_json(
                    item,
                    depth + 1,
                    format!("{path}[{i}]"),
                    max_decode_layers,
                    decode_escapes,
                    decoded_values,
                    count,
                    truncated,
                );
            }
        },
        serde_json::Value::Object(map) => {
            if depth >= JSON_MAX_DEPTH {
                *truncated = true;
                return;
            }
            for (k, v) in map {
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                walk_json(
                    v,
                    depth + 1,
                    child,
                    max_decode_layers,
                    decode_escapes,
                    decoded_values,
                    count,
                    truncated,
                );
            }
        },
        // Scalars become scannable strings so a nested container made only
        // of numbers/booleans still yields members (keeping the
        // container-replacement rule honest). Scalar values carry no
        // injection payload on their own.
        serde_json::Value::Number(n) => {
            if *count >= JSON_MAX_VALUES {
                return;
            }
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Owned(path),
                decoded: Cow::Owned(n.to_string()),
                field: true,
                text: true,
            });
            *count += 1;
        },
        serde_json::Value::Bool(b) => {
            if *count >= JSON_MAX_VALUES {
                return;
            }
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Owned(path),
                decoded: Cow::Owned(b.to_string()),
                field: true,
                text: true,
            });
            *count += 1;
        },
        _ => {},
    }
}

/// Parse a `Cookie:` header value (`a=b; c=d`) and decode each pair.
fn parse_cookies<'a>(
    header: &'a str,
    max_decode_layers: usize,
    decode_escapes: bool,
    cookies: &mut Vec<(Cow<'a, str>, Cow<'a, str>)>,
    decoded_values: &mut Vec<DecodedValue<'a>>,
) {
    for pair in header.split(';') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (pair, ""),
        };
        let key_decoded = multi_decode(k, max_decode_layers);
        let val_decoded = decode_value(v, max_decode_layers, decode_escapes);
        cookies.push((key_decoded.clone(), val_decoded.clone()));
        decoded_values.push(DecodedValue {
            source: ValueSource::Cookie,
            name: key_decoded,
            decoded: val_decoded,
            field: true,
            text: true,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_value_without_escape_marker_borrows() {
        // Strict-level `decode_value` used to wrap `decode_escapes_owned` in
        // `Cow::Owned` unconditionally, allocating and copying every value
        // even when no `\x`/`\u` marker was present.
        let decoded = decode_value("plain-value", 3, true);
        assert!(matches!(decoded, Cow::Borrowed(_)));
        assert_eq!(decoded, "plain-value");

        // A real marker is still resolved.
        assert_eq!(decode_value(r"a\x41", 3, true), "aA");
    }

    #[test]
    fn key_only_b64_and_escape_onions_join_scan_surface() {
        // `?JTI1MjhzZWxlY3Q…` — the whole SQLi payload rides in a 564B
        // key-only parameter: base64 → `%2528select…` → `(select
        // extractvalue(…`. It must clear the 512-era gate (1KB now) and the
        // b64 unwrap must run for keys.
        let key = "JTI1MjhzZWxlY3QlMjUyMGV4dHJhY3R2YWx1ZSUyNTI4eG1sdHlwZSUyNTI4JTI1MjclMjUzQyUyNTNGeG1sJTI1MjB2ZXJzaW9uJTI1M0QlMjUyMjEuMCUyNTIyJTI1MjBlbmNvZGluZyUyNTNEJTI1MjJVVEYtOCUyNTIyJTI1M0YlMjUzRSUyNTNDJTI1MjFET0NUWVBFJTI1MjByb290JTI1MjAlMjU1QiUyNTIwJTI1M0MlMjUyMUVOVElUWSUyNTIwJTI1MjUlMjUyMHZhcG90JTI1MjBTWVNURU0lMjUyMCUyNTIyJTI1MjclMjU3QyUyNTdDJTI1MjhzZWxlY3QlMjUyMHZlcnNpb24lMjUyMGZyb20lMjUyMHYlMjUyNGluc3RhbmNlJTI1MjklMjU3QyUyNTdDJTI1MjdCdXJwJTI1MkYlMjUyMiUyNTNFJTI1MjV2YXBvdCUyNTNCJTI1NUQlMjUzRSUyNTI3JTI1MjklMjUyQyUyNTI3JTI1MkZsJTI1MjclMjUyOSUyNTIwZnJvbSUyNTIwZHVhbCUyNTI5";
        let req = normalize_request("GET", "/", key, &[], None, 3, true);
        let unwrapped = req
            .decoded_values
            .iter()
            .find(|v| v.name == "b64" || v.name.ends_with(".b64"))
            .expect("b64-unwrapped key");
        assert!(
            unwrapped.decoded.contains("(select extractvalue"),
            "decoded head: {:?}",
            &unwrapped.decoded[..unwrapped.decoded.len().min(80)]
        );

        // `\u0025\u0032\u0035\u0032\u0038select…` as a percent-encoded
        // key-only parameter: the escape pass resolves to `%2528select`, and
        // the freshly exposed percent layer must be decoded again instead of
        // stopping at one visible form.
        let escaped_key = "%5Cu0025%5Cu0032%5Cu0035%5Cu0032%5Cu0038s%5Cu0065%5Cu006C%5Cu0065%5Cu0063%5Cu0074%5Cu0020%5Cu0074";
        let req =
            normalize_request("GET", "/", escaped_key, &[], None, 3, true);
        assert!(
            req.decoded_values
                .iter()
                .any(|v| v.decoded.contains("(select t")),
            "no value carries the twice-decoded form; got {:?}",
            req.decoded_values
                .iter()
                .map(|v| v.decoded.clone())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn parses_query_and_cookies() {
        let headers = vec![
            ("User-Agent".to_string(), "curl/8.0".to_string()),
            ("Cookie".to_string(), "a=1; b=hello%20world".to_string()),
        ];
        let req = normalize_request(
            "get",
            "/foo/./bar",
            "x=1&y=hello%20world",
            &headers,
            None,
            3,
            false,
        );
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/foo/bar");
        assert_eq!(req.full_uri, "/foo/bar?x=1&y=hello world");
        let cookies: Vec<(&str, &str)> = req
            .cookies
            .iter()
            .map(|(k, v)| (k.as_ref(), v.as_ref()))
            .collect();
        assert_eq!(cookies, vec![("a", "1"), ("b", "hello world")]);
        // path + 2 query keys + 2 query values + UA + 2 cookies
        assert_eq!(req.decoded_values.len(), 8);
    }

    #[test]
    fn double_encoded_payloads_are_decoded() {
        let req = normalize_request(
            "GET",
            "/x",
            "p=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
            &[],
            None,
            3,
            false,
        );
        let v = req
            .decoded_values
            .iter()
            .find(|v| v.name == "p")
            .expect("param p");
        assert_eq!(v.decoded, "../../etc/passwd");
    }

    #[test]
    fn skips_authorization_header() {
        let headers =
            vec![("Authorization".to_string(), "Bearer xyz".to_string())];
        let req = normalize_request("GET", "/", "", &headers, None, 3, false);
        assert!(!req
            .decoded_values
            .iter()
            .any(|v| v.source == ValueSource::Header
                && v.name == "authorization"));
    }

    #[test]
    fn overlong_utf8_is_restored() {
        // `%C0%BC` is the overlong encoding of `<`; the byte-wise decoder
        // must restore it and keep scanning the payload behind it.
        let req = normalize_request(
            "GET",
            "/",
            "q=%C0%BCscript%3Ealert(1)%3C/script%3E",
            &[],
            None,
            3,
            false,
        );
        let v = req
            .decoded_values
            .iter()
            .find(|v| v.name == "q")
            .expect("param q");
        assert_eq!(v.decoded, "<script>alert(1)</script>");
    }

    #[test]
    fn base64_wrapped_json_payload_is_expanded() {
        // `eyJpZCI6IjEgYW5kIDE9MiJ9` = `{"id":"1 and 1=2"}`: the b64 pass
        // must surface the decoded container's members as scannable fields.
        let req = normalize_request(
            "GET",
            "/",
            "name=eyJpZCI6IjEgYW5kIDE9MiJ9",
            &[],
            None,
            3,
            false,
        );
        let b64 = req
            .decoded_values
            .iter()
            .find(|v| v.name == "name.b64.id")
            .expect("expanded b64 JSON member");
        assert_eq!(b64.decoded, "1 and 1=2");
        assert!(b64.field);
        // The container itself is replaced by its members (the `"k":v`
        // shape trips quote-keyword), so only the member is present.
        assert!(!req.decoded_values.iter().any(|v| v.name == "name.b64"));
    }

    #[test]
    fn base64_double_wrap_is_expanded() {
        // b64(b64("1 union select password from users"))
        let inner = "1 union select password from users";
        use base64::Engine as _;
        let once =
            base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
        let twice =
            base64::engine::general_purpose::STANDARD.encode(once.as_bytes());
        let query = format!("q={twice}");
        let req = normalize_request("GET", "/", &query, &[], None, 3, false);
        let expanded = req
            .decoded_values
            .iter()
            .find(|v| v.name == "q.b64.b64")
            .expect("second-layer expansion");
        assert_eq!(expanded.decoded, inner);
    }

    #[test]
    fn base64_binary_and_hex_stay_untouched() {
        // An md5 hex string is base64-alphabet-compatible but decodes to
        // binary — it must not surface as an expanded value.
        let req = normalize_request(
            "GET",
            "/",
            "h=d41d8cd98f00b204e9800998ecf8427e",
            &[],
            None,
            3,
            false,
        );
        assert!(!req
            .decoded_values
            .iter()
            .any(|v| v.name.starts_with("h.b64")));
        // Data-URI prefixes carry ':'/';' and never match the alphabet.
        let req = normalize_request(
            "GET",
            "/",
            "d=data%3Aimage%2Fpng%3Bbase64%2CiVBORw0KGgoAAAANSUhEUg",
            &[],
            None,
            3,
            false,
        );
        assert!(!req
            .decoded_values
            .iter()
            .any(|v| v.name.starts_with("d.b64")));
    }

    #[test]
    fn headers_are_borrowed_not_copied() {
        let headers = vec![("X-Custom".to_string(), "probe".to_string())];
        let body = b"payload".to_vec();
        let req =
            normalize_request("GET", "/", "", &headers, Some(&body), 3, false);
        assert_eq!(req.headers.len(), 1);
        assert_eq!(req.body, Some(body.as_slice()));
        assert_eq!(req.body_str(), Some("payload"));
    }

    #[test]
    fn method_borrowed_when_uppercase() {
        let req = normalize_request("GET", "/", "", &[], None, 3, false);
        assert!(matches!(req.method, Cow::Borrowed("GET")));
        let req = normalize_request("get", "/", "", &[], None, 3, false);
        assert!(matches!(req.method, Cow::Owned(_)));
        assert_eq!(req.method, "GET");
    }

    #[test]
    fn escapes_decoded_only_when_enabled() {
        let headers = vec![];
        let req = normalize_request(
            "GET",
            "/x",
            r"p=%5Cx3cscript%3E",
            &headers,
            None,
            3,
            false,
        );
        let v = req
            .decoded_values
            .iter()
            .find(|v| v.name == "p")
            .expect("param p");
        assert_eq!(v.decoded, r"\x3cscript>");
        assert!(!v.decoded.contains("<script"));

        let req = normalize_request(
            "GET",
            "/x",
            r"p=%5Cx3cscript%3E",
            &headers,
            None,
            3,
            true,
        );
        let v = req
            .decoded_values
            .iter()
            .find(|v| v.name == "p")
            .expect("param p");
        assert_eq!(v.decoded, "<script>");
    }

    #[test]
    fn unicode_escape_decoded() {
        assert_eq!(decode_escapes(r"a\u003cb"), "a<b");
        assert_eq!(decode_escapes("no escapes"), "no escapes");
        // Incomplete / invalid escapes stay verbatim.
        assert_eq!(decode_escapes(r"\xzz"), r"\xzz");
        assert_eq!(decode_escapes(r"\uD83D"), r"\uD83D");
    }

    #[test]
    fn multipart_text_parts_are_typed_fields() {
        let body = "--XyZ\r\n\
            Content-Disposition: form-data; name=\"q\"\r\n\r\n\
            1' OR '1'='1\r\n\
            --XyZ\r\n\
            Content-Disposition: form-data; name=\"upload\"; filename=\"a.bin\"\r\n\
            Content-Type: application/octet-stream\r\n\r\n\
            BINARY\r\n\
            --XyZ--\r\n";
        let headers = vec![(
            "content-type".to_string(),
            "multipart/form-data; boundary=XyZ".to_string(),
        )];
        let req = normalize_request(
            "POST",
            "/upload",
            "",
            &headers,
            Some(body.as_bytes()),
            3,
            true,
        );
        let field = req
            .decoded_values
            .iter()
            .find(|value| value.field && value.name == "q")
            .expect("the text part must be a typed field");
        assert!(field.decoded.contains("1' OR '1'='1"));
        // The file part is not a form field; it stays in the blob scan.
        assert!(!req
            .decoded_values
            .iter()
            .any(|value| value.field && value.name == "upload"));
    }

    /// H1: a part longer than the per-value decode cap is a *value* cut, not a
    /// structural one. The marker an operator reads must not say "the part
    /// list was truncated" when only one field was long.
    #[test]
    fn a_long_part_reports_a_value_cut_not_a_structural_one() {
        let long = "x".repeat(MAX_DECODED_VALUE_LEN + 64);
        let body = format!(
            "--X\r\nContent-Disposition: form-data; name=\"body\"\r\n\
             Content-Type: text/plain\r\n\r\n{long}\r\n--X--\r\n"
        );
        let headers = vec![(
            "Content-Type".to_string(),
            "multipart/form-data; boundary=X".to_string(),
        )];
        let req = normalize_request(
            "POST",
            "/comment",
            "",
            &headers,
            Some(body.as_bytes()),
            3,
            false,
        );
        assert!(req.truncation.multipart_values, "{:?}", req.truncation);
        assert!(!req.truncation.multipart_parts, "{:?}", req.truncation);
        let detail = req.truncation.detail().unwrap_or_default();
        assert!(detail.contains("multipart-values"), "{detail}");
    }

    #[test]
    fn multipart_parts_are_bounded() {
        // More parts than the cap must not create more than the cap of typed
        // fields; the excess is covered by the blob scan only.
        let mut body = String::new();
        for i in 0..(MAX_MULTIPART_PARTS + 16) {
            body.push_str(&format!(
                "--X\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nv{i}\r\n"
            ));
        }
        body.push_str("--X--\r\n");
        let headers = vec![(
            "content-type".to_string(),
            "multipart/form-data; boundary=X".to_string(),
        )];
        let req = normalize_request(
            "POST",
            "/upload",
            "",
            &headers,
            Some(body.as_bytes()),
            3,
            false,
        );
        let fields = req
            .decoded_values
            .iter()
            .filter(|value| value.field && value.name.starts_with('f'))
            .count();
        assert!(fields <= MAX_MULTIPART_PARTS);
        assert!(fields > 0);
    }

    /// Regression (2026-11-13 audit, P1): the parameter past the cap must
    /// still reach the scan surface as a blob, and the truncation must be
    /// reported instead of silently dropped.
    #[test]
    fn query_tail_past_the_cap_is_scanned_and_reported() {
        let mut query = (0..MAX_QUERY_PARAMS)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join("&");
        // Percent-encoded on purpose: the tail blob must be decoded, or an
        // attacker who pads past the cap hides the payload from the engine.
        query.push_str("&q=%27+OR+1%3D1--");
        let req = normalize_request("GET", "/", &query, &[], None, 3, false);
        assert!(req.truncation.query_params);
        assert!(req
            .decoded_values
            .iter()
            .any(|value| value.decoded.contains("OR 1=1--")));
        assert!(req
            .truncation
            .detail()
            .is_some_and(|detail| detail.contains("query-params")));
    }

    #[test]
    fn form_tail_past_the_cap_is_scanned_and_reported() {
        let mut body = (0..MAX_FORM_PARAMS)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join("&");
        body.push_str("&q=1' OR 1=1--");
        let headers = vec![(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let req = normalize_request(
            "POST",
            "/login",
            "",
            &headers,
            Some(body.as_bytes()),
            3,
            false,
        );
        assert!(req.truncation.form_params);
        assert!(req
            .decoded_values
            .iter()
            .any(|value| value.decoded.contains("OR 1=1--")));
    }

    /// Regression (2026-11-13 audit, P1): `FF FE` on a urlencoded body is
    /// two bytes to the origin, not a UTF-16 BOM. The form payload must stay
    /// in the scan surface.
    #[test]
    fn bom_prefixed_form_body_stays_scannable() {
        let headers = vec![(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let body = b"\xFF\xFE&q=%27+OR+1%3D1--";
        let req = normalize_request(
            "POST",
            "/login",
            "",
            &headers,
            Some(body),
            3,
            false,
        );
        assert!(
            req.decoded_values
                .iter()
                .any(|value| value.decoded.contains("' OR 1=1--")),
            "payload missing from scan surface: {:?}",
            req.decoded_values
                .iter()
                .map(|value| value.decoded.as_ref())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn decoded_values_and_lengths_are_bounded() {
        // A huge query must not explode into unbounded scan values; every
        // surviving value is capped at MAX_DECODED_VALUE_LEN.
        let query = (0..MAX_QUERY_PARAMS * 4)
            .map(|i| format!("k{i}={}", "a".repeat(200)))
            .collect::<Vec<_>>()
            .join("&");
        let req = normalize_request("GET", "/", &query, &[], None, 3, false);
        assert!(req.decoded_values.len() <= MAX_DECODED_VALUES);
        assert!(req
            .decoded_values
            .iter()
            .all(|v| v.decoded.len() <= MAX_DECODED_VALUE_LEN));
    }

    #[test]
    fn plus_is_space_in_query_and_form_body() {
        let req = normalize_request(
            "GET",
            "/",
            "id=%27+OR+1%3D1--",
            &[],
            None,
            3,
            false,
        );
        let v = req
            .decoded_values
            .iter()
            .find(|v| v.name == "id")
            .expect("param id");
        assert_eq!(v.decoded, "' OR 1=1--");

        let headers = vec![(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let req = normalize_request(
            "POST",
            "/",
            "",
            &headers,
            Some(b"q=waitfor+delay+%270:0:10%27".as_slice()),
            3,
            false,
        );
        let v = req
            .decoded_values
            .iter()
            .find(|v| v.name == "q")
            .expect("body param q");
        assert_eq!(v.decoded, "waitfor delay '0:0:10'");
    }

    #[test]
    fn plus_stays_literal_in_headers_and_encoded_plus() {
        let headers =
            vec![("User-Agent".to_string(), "C++_runtime".to_string())];
        let req =
            normalize_request("GET", "/a+b", "k=%2B", &headers, None, 3, false);
        let ua = req
            .decoded_values
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case("user-agent"))
            .expect("ua value");
        assert_eq!(ua.decoded, "C++_runtime");
        let v = req
            .decoded_values
            .iter()
            .find(|v| v.name == "k")
            .expect("param k");
        assert_eq!(v.decoded, "+");
    }

    #[test]
    fn json_valued_query_param_is_unpacked() {
        // `?j={"id":"1 and 1=2"}` — the container shape hides the member
        // from the detectors unless the query parser unpacks it like form
        // fields do. URL-encoded form: %7B%22id%22%3A%221%20and%201%3D2%22%7D
        let req = normalize_request(
            "GET",
            "/",
            "j=%7B%22id%22%3A%221%20and%201%3D2%22%7D",
            &[],
            None,
            3,
            false,
        );
        let member = req
            .decoded_values
            .iter()
            .find(|v| v.name == "j.id")
            .expect("unpacked JSON member");
        assert_eq!(member.decoded, "1 and 1=2");
        assert!(member.field);
        // The container itself is replaced by its members (its `"k":v`
        // shape trips quote-keyword on benign payloads).
        assert!(!req.decoded_values.iter().any(|v| v.name == "j"));
    }

    #[test]
    fn base64_json_with_unicode_escapes_is_expanded() {
        // b64 of `{"id":"1 un\u0069on select password from users"}` — the
        // transport-decoded text carries literal `\u` escapes that would
        // leave the union keyword invisible behind the escape sequence.
        use base64::Engine as _;
        let inner = r#"{"id":"1 un\u0069on select password from users"}"#;
        let wrapped =
            base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
        let query = format!("q={wrapped}");
        let req = normalize_request("GET", "/", &query, &[], None, 3, false);
        let member = req
            .decoded_values
            .iter()
            .find(|v| v.name == "q.b64.id")
            .expect("expanded b64 JSON member");
        assert_eq!(member.decoded, "1 union select password from users");
    }

    #[test]
    fn base64_json_with_bare_control_chars_is_unpacked() {
        // b64 of a JSON container with bare control bytes in structure
        // positions (stray CR after a key, NUL before the closing brace):
        // the strict parse refuses them, so the unpack must strip and
        // retry — and the member value here is itself base64 (layer 2),
        // `` ; echo `/bin/cat /etc/hosts` ``.
        use base64::Engine as _;
        let inner = "{\r\t\"trajectory\"\r:false,\"policy\":\t\"OyBlY2hvIGAvYmluL2NhdCAvZXRjL2hvc3RzYA==\"\x00} ";
        let wrapped =
            base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
        let query = format!("q={wrapped}");
        let req = normalize_request("GET", "/", &query, &[], None, 3, false);
        let layer2 = req
            .decoded_values
            .iter()
            .find(|v| v.name == "q.b64.policy.b64")
            .expect("layer-2 expansion");
        assert_eq!(layer2.decoded, "; echo `/bin/cat /etc/hosts`");
    }

    #[test]
    fn unencoded_query_and_header_values_are_borrowed() {
        let query = "q=plain-value";
        let headers = vec![("x-test".to_string(), "plain-header".to_string())];
        let req =
            normalize_request("GET", "/", query, &headers, None, 3, false);
        let query_value = req
            .decoded_values
            .iter()
            .find(|value| {
                value.source == ValueSource::QueryParam && value.name == "q"
            })
            .expect("query value");
        assert!(matches!(query_value.decoded, Cow::Borrowed(_)));
        let header_value = req
            .decoded_values
            .iter()
            .find(|value| value.source == ValueSource::Header)
            .expect("header value");
        assert!(matches!(header_value.decoded, Cow::Borrowed(_)));
    }

    #[test]
    fn full_uri_is_built_without_changing_query_shape() {
        let req = normalize_request(
            "GET",
            "/a%2Fb",
            "x=1&flag&y=%2F",
            &[],
            None,
            3,
            false,
        );
        assert_eq!(req.full_uri, "/a/b?x=1&flag=&y=/");
    }
}
