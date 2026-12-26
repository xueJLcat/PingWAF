---
title: API
description: REST groups, authentication, the gRPC control-plane contract, API keys and automation entry points.
minutes: 7
---

Explicit ingress sites are identified by UUID. Site writes accept `ingress_port` and `ingress_protocol` together. Enabling an assigned listener requires current agent session and bind evidence. Migration 000107 enables custom ingress writes.

## REST

The **Static sites** console uses site-scoped immutable releases, private file workspaces and node directory import jobs. Administrators preview an exact draft revision before publishing. Query `GET /api/v1/static-site-operations/{id}` to track individual node receipts after publication or withdrawal.

Every endpoint lives under `/api/v1` on the control-plane address, `https://<host>:9080/api/v1`. Authentication is a bearer access token:

```bash
TOKEN=$(curl -s -X POST https://localhost:9080/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"admin@pingwaf.local","password":"..."}' | jq -r .access_token)

curl -s https://localhost:9080/api/v1/sites -H "Authorization: Bearer $TOKEN"
```

A login returns `access_token`, `refresh_token`, `token_type: Bearer`, `expires_in` (43200 seconds) and `role`. Only `/auth/login`, `/auth/register`, `/auth/status`, the two passkey steps, `/health` and `/version` are unauthenticated. `/system/*` additionally requires an administrator.

## Endpoint groups

| Group | Representative endpoints |
| --- | --- |
| Auth | `POST /auth/login`, `POST /auth/refresh`, `GET|PUT /auth/me`, `PUT /auth/password` |
| Sites | `GET|POST /sites`, `GET|PUT|DELETE /sites/{id}`, `POST /sites/{id}/clone` |
| Rules | `GET|POST /sites/{id}/rules`, `GET|PUT|DELETE /sites/{id}/rules/{rule_id}`, `POST /sites/{id}/waf/defaults` |
| WAF | `GET|PUT /sites/{id}/waf/settings`, `GET /sites/{id}/waf/posture`, `GET /managed-rules` |
| Logs | `GET /logs/security`, `GET /logs/access`, `GET /logs/access/{id}`, `DELETE /logs/purge` |
| Agents | `GET /agents`, `POST /agents/enroll`, `PUT /agents/{id}/sites`, `POST /agents/{id}/commands` |
| Config versions | `GET /config-versions`, `GET /config-versions/{id}`, `DELETE /config-versions/{id}`, `POST /config-versions/{id}/rollback`, `POST /config-versions/prune` |
| System | `GET /system/metrics`, `/system/profile`, `/system/nodes`, `/system/status` |

Site-scoped calls read and write through the tenant boundary (`load_site_read` / `load_site_write`), so a token only sees the sites it is allowed to manage. The complete reference, including every query parameter and response shape, is `docs/api.md` in the repository.

## Certificate sharing

A linked or available certificate omits its DNS provider credentials from site-scoped responses. Selecting a shared certificate serves its PEM pair; only the owner can issue or renew it. For custom listeners, HTTP-01 is unavailable. HSTS conflicts with overlapping custom HTTP hostnames, and a custom HTTP site cannot force an HTTPS redirect.

One certificate (e.g. a wildcard) can serve several sites. A site sees its owned certificates plus the ones shared with it — each with a `relation` field (`owner`, `linked`, or `available`). The certificate's owning site keeps driving renewals and ACME bookkeeping.

| Endpoint | Purpose |
| --- | --- |
| `GET /sites/{id}/certificate-links` | Certificates shared with this site (same shape as the certificate list) |
| `POST /sites/{id}/certificate-links` | Link a certificate: `{ "certificate_id": "uuid" }` → `201`; `409` if the site already owns or uses it; `404` if the owning site is not readable |
| `DELETE /sites/{id}/certificate-links/{cert_id}` | Unlink → `204`; `409` while the certificate is the site's current TLS selection |
| `GET /sites/{id}/certificates/available` | Certificates this site may still link |

`PUT /sites/{id}/ssl-settings` accepts a `certificate_id` the site owns or has linked (otherwise `400 does not belong to this site and is not linked to it`) and `clear_certificate: true` to detach the current one. Selecting a certificate clears the legacy inline PEM copy on `site_ssl` — the selected certificate is always what the edge serves.

During restore, each surviving site's TLS selection must resolve to a certificate
it owns or may use through a grant. A restore that would invalidate selections
or grants returns `409` with the affected site and certificate IDs. Certificates
restored with their original IDs keep their event history.

## Path exceptions

Operators can whitelist request paths that skip selected protection layers (`waf`, `bot`, `access`, `basic_auth`, `mtls`, `ai_bot`, `rate_limit`, `challenge`, or `*`). Path exceptions can be saved and are enforced in every WAF mode — an observation-mode site and a block-mode site honour the same rule. Paused sites, fail-closed edges and dynamic IP bans are never bypassed. With `log_hits: true` each hit is recorded as a `path_bypass` security event. `challenge` waives every challenge source (WAF rule/scoring challenges, CC and rate-limit challenge actions, bot protection, IP/geo rules and the standalone challenge plugin). Blocks and every check after the challenge, basic auth included, still run. A skipped WAF, rate-limit, bot or IP/geo challenge is recorded as a `monitor` security event.

| Endpoint | Purpose |
| --- | --- |
| `GET /sites/{id}/path-exceptions` | List exceptions (≤64 per site, unique `path`) |
| `POST /sites/{id}/path-exceptions` | Create: `path` (starts with `/`, ≤512; a pattern for `regex`), `match_type` (`prefix`/`exact`/`wildcard`/`regex` — unanchored, case-sensitive Rust regex), `skip_layers`, `note`, `log_hits`, `enabled` |
| `GET|PUT|DELETE /sites/{id}/path-exceptions/{id}` | Read / partial update / delete (`204`) |

## Custom page scopes

Custom pages (`GET|POST /error-pages`, administrators; the API path keeps the historical name) carry a `scope`:

- **`site`** (default) — replaces error responses of matched sites; status
  codes 400–599; templates render the full context (`request_id`,
  `error_code`, `site_name`, `client_ip`, …).
- **`unmatched_host`** — the edge's fallback for requests whose `Host`
  matches no configured site (bare IP + port, unknown hostnames). Only 404,
  421 and 503 are accepted; duplicates per `(scope, status_code)` answer
  `409`. The fallback exists only while at least one enabled page of this
  scope is configured — otherwise the gateway keeps its plain default 404 —
  and it never overrides a matched site's own locations. Its template gets
  only `{{ host }}` (HTML-escaped) and `{{ request_id }}`; responses carry
  `Cache-Control: no-store`.
- **`challenge`** — the JS / managed / interactive challenge page; fixed
  status 503 and `text/html`. Presentation only: the compiled challenge
  scripts are injected with `{{ challenge_scripts | safe }}`; the template
  must keep the `countdown`, `title`, `subtitle`, `status`, `spinnerWrap`,
  `progressBar` and `progressFill` ids and must not contain `<script>`. This
  scope is separate from the site and unmatched-host 503 error pages; editing
  it does not change them.

## Site clone credentials

A clone starts paused and retains the source’s forwarded-header trust settings. Default-to-default clones copy owned TLS material under new IDs. If either ingress is custom, provision server certificates and mTLS credentials separately. Certificate sharing grants never transfer. Basic Auth credentials and visitor authorizations still copy; the copied OIDC configuration starts disabled. Review the callback and identity-provider registration before enabling it.

## Cache rule precedence and presets

Caching has two layers: explicit rules (the `cache-rules` endpoints, matched
by expression) and the five extension-based category presets on
`cache-settings` (`web_assets`, `image`, `media`, `other`, `html`). Explicit
rules evaluate **first**, presets after — first match wins — and presets
match only by file extension, so API endpoints and extension-less paths
need an explicit rule. A site with only presets still caches; the REST API
is unchanged (`cache-rules` + `cache-settings`), the console's merged list
is presentation only. The console's *Convert to rule* action turns a preset
into an explicit `http.request.uri.path matches "(?i)\.(?:ext|…)$"` rule
with the preset's extensions and TTLs and disables the preset.

## Flush logs

`POST /agents/flush-logs` (administrators) asks every connected agent to ship its in-memory log buffer immediately instead of waiting out the batch interval. Returns `{ "delivered": N, "offline": M }`; offline agents are counted but not queued, and `delivered` means the command was handed over — not that the entries are stored yet.

## gRPC

Agents use the `ControlPlane` service on port `9090`, defined in `pingwaf-proto/proto/control_plane.proto`. It carries `RegisterAgent`, `Heartbeat`, `SyncRules`, `ShipLogs`, `ShipCertEvents`, `ShipMetrics` and `GetSiteConfig`, plus the visitor session RPCs used by the challenge flow. TLS is the default; `grpc_tls_mode = "off"` is a deliberate downgrade for trusted networks only.

## API keys

Service accounts authenticate with keys prefixed `pwk_`, generated with 128 bits of entropy and stored as bcrypt hashes — the plaintext is shown once, at creation. Each key carries `read` or `write` scope and an expiry.

```bash
curl -s -X POST https://localhost:9080/api/v1/keys \
  -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"name":"ci","scopes":["read"],"expires_in_days":90}'
```

## MCP

The control plane exposes a Streamable HTTP MCP endpoint at `POST /mcp` (root path, deliberately outside `/api/v1`). It accepts either a `pwk_…` API key or a JWT. A key needs `read` or `write` to be accepted; write tools additionally require `write` on the key. A key is fleet-wide — all sites, including the admin-only tools such as the control-plane audit log and defense settings — only when it carries `write` **and** its owner is an administrator. A read-only key is scoped to the sites its owner owns, so an agent enrolment key (which used to carry `read`) can never read another tenant's data through MCP. `GET` and `DELETE` return `405`, and request bodies are capped at 256 KiB. This is the intended way to let an assistant inspect sites, rules and logs without handing it dashboard credentials; the built-in AI assistant calls the same tools and sends the results to the provider configured under Settings → AI assistant, so enable it only where that data may leave the deployment.

## Notifications

Add a ServerChan channel under Notifications and enter its Turbo or ServerChan³ SendKey. Choose its subscribed events, rotate the key, or use the test action to check delivery.

Webhook notifications are configured with `PINGWAF_WEBHOOK_URL`, and the notification routes expose the current configuration from the console. Use them to fan out security events to your existing alerting pipeline.

## Automation recipes

- **Review configuration changes** — list recorded summaries with `GET /config-versions`. Fetch a snapshot with `GET /config-versions/{id}`. To compare, find the previous version using the same scope and `before_id`.
- **Undo removal of ZIP sites** — restore the local pre-restore backup from **Config versions** to recover the sites and their ZIP release history. For cross-installation recovery, use a deployment database backup. A downloaded `.pwb.json` contains ZIP digests only.
- **Enroll edges**. A native panel returns an install command, a separate key and `agent_package` via `POST /agents/enroll`. The node fetches the matching Linux AMD64 package from the panel. Pass the key via the hidden prompt or private stdin and keep the response out of logs.
- **Ship logs** — poll `/logs/security` for blocked requests, or enable Elasticsearch shipping and query it directly.
