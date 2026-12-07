# Pingap ACME

Automatic TLS certificates for [Pingap](https://github.com/vicanso/pingap) from
Let's Encrypt.

Pingap can obtain and renew certificates on its own: you declare the domains, and
a background service orders, validates and installs the certificate, then renews
it before expiry. Both HTTP-01 and DNS-01 challenges are supported; DNS-01 is
what makes wildcard certificates possible.

## HTTP-01

The simplest setup. Pingap must be reachable on port 80 from the internet, and
the domain must resolve to it.

```toml
[certificates.pingap]
domains = "pingap.io,www.pingap.io"
acme = "lets_encrypt"
buffer_days = 30

[servers.https]
addr = "0.0.0.0:443"
locations = ["app"]
global_certificates = true
enabled_h2 = true
```

Pingap serves the challenge on `/.well-known/acme-challenge/<token>` itself. If
no server in the configuration listens on port 80, one named `lets encrypt` is
added automatically for the duration — you do not need to declare it.

The one-command quick start does the same thing with no config file at all:

```bash
pingap --domain=pingap.io --upstream=192.168.1.1:3000
```

## DNS-01

Needed for wildcards, and for hosts that are not publicly reachable on port 80.

```toml
[certificates.wildcard]
domains = "*.pingap.io,pingap.io"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "https://api.cloudflare.com?token=$ENV:CF_TOKEN"
buffer_days = 30
```

| `dns_provider` | Service | `dns_service_url` |
| --- | --- | --- |
| `ali` | Alibaba Cloud DNS | `https://alidns.aliyuncs.com?access_key_id=xxx&access_key_secret=xxx` |
| `cf` | Cloudflare | `https://api.cloudflare.com?token=xxx` |
| `huawei` | Huawei Cloud DNS | `https://dns.{region}.myhuaweicloud.com?access_key_id=xxx&access_key_secret=xxx` |
| `he` | Hurricane Electric | `https://dns.he.net?username=$ENV:HE_Username&password=$ENV:HE_Password` |
| `route53` | Amazon Route 53 | `https://route53.amazonaws.com?hosted_zone_id=Z123EXAMPLE` |
| `tencent` | DNSPod / Tencent Cloud | `https://dnspod.tencentcloudapi.com?access_key_id=xxx&access_key_secret=xxx` |
| `manual` or unset | — | No API. The TXT record is logged and you add it yourself. |

The canonical names are `ali` and `cf`; `aliyun` and `cloudflare` are accepted
as aliases because earlier documentation used those spellings. Anything else is
rejected by `pingap -t` rather than quietly falling back to the manual task and
waiting for a TXT record nobody is going to add.

Any value in `dns_service_url` may be written as `$ENV:NAME` and is read from the
environment, so credentials stay out of the configuration file.

Hurricane Electric uses the dns.he.net account login password for hosted
DNS record management. Use a dedicated account instead of a personal account.
Accounts with two-factor authentication (2FA) cannot use this form login.
Prefer `$ENV:HE_Password` and set `HE_Password` in the issuing process's
environment. The issuer expands `$ENV:` in either credential at runtime.

A literal password in `CertificateConf.dns_service_url` is stored in clear
text in the config file or etcd and may be included in backups. Managed
PingWAF also stores literal passwords in the database under `acme_dns_config`
and sends them to the issuer agent as part of its configuration. Certificate
API responses can include the stored value. Percent-encode reserved URL
characters if supplying a literal password in `dns_service_url`.

This provider is best-effort. It submits and parses the dns.he.net HTML
management forms because there is no official hosted-record management API
for this workflow. A change to those pages can break it.

The provider adds the `_acme-challenge` TXT record, waits for validation, and
removes it afterwards.

The record name and the zone it belongs to are resolved in one place
(`dns_zone.rs`), not by splitting the name at a dot. The public suffix list
gives the candidate zones — `mh.example.com` and `example.com` for
`_acme-challenge.mh.example.com` — and the provider then uses the longest zone
it actually hosts. So a certificate for `*.mh.example.com` works whether
`example.com` or `mh.example.com` is the hosted zone:

| Hosted zone | `DomainName` / zone | `RR` / record name |
| --- | --- | --- |
| `example.com` | `example.com` | `_acme-challenge.mh` |
| `mh.example.com` | `mh.example.com` | `_acme-challenge` |

Alibaba and Tencent discover the zone from the provider's own "domain does not
exist" answer, so an existing credential needs no extra permission; Cloudflare
and Huawei query each candidate zone. When no candidate matches, the error
names the provider, the record name and every candidate tried (plus the
provider's refusal when it would not answer). Configuration and credentials
are unchanged.

With `manual` (or an empty provider) the challenge is attempted only once per
process start, since there is nothing to poll; the full record name and the TXT
value are logged, and the value is also written to the storage category, from
where the hourly sweep removes it a day later.

### Amazon Route 53

Select DNS-01 and `route53`. Include both hostnames on the site for a single
certificate covering the apex and wildcard. On EC2, attach an instance role
and enable IMDSv2.
The agent uses the AWS SDK credential chain. Supply any non-EC2 credentials
through the process environment or shared AWS configuration. The provider uses
the AWS commercial Route 53 endpoint.

An optional `hosted_zone_id` selects a public hosted zone. With no ID, the agent
lists public hosted zones, selects the closest matching zone and checks its NS
records with the agent's DNS resolver. Configure the zone ID if discovery is
ambiguous. Use a resolver with a public DNS view for ACME.

Allow `route53:GetHostedZone`, `route53:ListResourceRecordSets` and
`route53:ChangeResourceRecordSets` on the selected zone. Discovery also requires
`route53:ListHostedZones`. Where possible, restrict mutations to the
`_acme-challenge` TXT names and the `CREATE` and `DELETE` actions. Deploy one
issuer per certificate and distribute its PEM to other agents. When the
control plane’s embedded data plane is the issuer, set
`PINGAP_DISABLE_ACME=true` on agents that only consume its certificates.
Independent issuers can open duplicate orders even when TXT updates preserve
both values. Cleanup removes values from acknowledged writes. A timed-out
write can leave a TXT value for an operator to review.

## Certificate configuration

| Key | Type | Description |
| --- | --- | --- |
| `domains` | string | Comma-separated domain list |
| `acme` | string | `lets_encrypt` to enable ACME for this certificate |
| `dns_challenge` | bool | Use DNS-01 instead of HTTP-01 |
| `dns_provider` | string | `ali`, `cf`, `huawei`, `tencent`, `route53`, `he`, `manual` |
| `dns_service_url` | string | Provider endpoint and credentials |
| `buffer_days` | int | Renew this many days before expiry |
| `is_default` | bool | Serve this certificate when SNI matches nothing |

`buffer_days` is the renewal margin: with `30`, a 90-day Let's Encrypt
certificate is renewed at day 60.

## Where certificates are stored

Issued certificates are written back through the configuration storage, which
means:

- With **etcd**, every instance sharing the backend picks up the new certificate
  automatically. Only one of them needs to do the ordering.
- With **file** storage, the certificate lands in the configuration directory.
- With the **quick start**, the certificate is persisted to
  `~/.pingap/acme/<domains>.toml` (owner-readable only) and restored on the next
  start.

The HTTP-01 challenge token also round-trips through configuration storage, which
is why ACME needs a writable backend. Tokens are stored with a `created_at`
timestamp and swept hourly: anything older than a day (far outside the window in
which any instance sharing the storage could still be serving it to the CA) is
deleted, so tokens no longer accumulate in the storage category forever.

The ACME account is stored there too, as the `lets_encrypt_account` entry of the
storage category (`lets_encrypt_staging_account` against the staging CA), and
reused by every later order on any instance sharing the backend. An account was
registered per order before, which Let's Encrypt rate-limits per IP; a stored
account that no longer works is replaced by a new one. The entry holds the
account's private key, like a certificate entry holds its `tls_key`.

## Environment

| Variable | Effect |
| --- | --- |
| `PINGAP_DISABLE_ACME` | Set to `1`/`true`/`yes`/`on` to skip the ACME background task. The port-80 listener remains, but it no longer intercepts challenge paths. `false`/`0` and similar values keep ACME enabled. |
| `PINGAP_ACME_STAGING` | Set to `1`/`true`/`yes`/`on`/`staging` to use the Let's Encrypt staging directory and its separate stored account. Unset, `production`, or any other value keeps production. For tests only: staging certificates are not trusted by clients. |

Useful in staging or in tests, where you want the rest of the configuration to
behave identically without contacting Let's Encrypt.

## Rate limits

Let's Encrypt allows **5 duplicate certificates per week** for the same set of
domains. Never delete the persisted certificate as part of a restart or deploy
script, and be careful with ephemeral containers that lose their config
directory — a crash loop can burn the weekly quota in minutes.

## Adding a DNS provider

Implement `AcmeDnsTask`:

```rust
#[async_trait]
pub trait AcmeDnsTask: Sync + Send {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()>;
    /// Called when the challenge is over; removes the record added above.
    async fn done(&self) -> Result<()>;
}
```

then wire the provider name into the match in `lets_encrypt.rs`. See
`dns_cf.rs` for the smallest existing example.

Resolve the zone through `dns_zone::RecordName` and either
`resolve_zone` (probe the provider's own API, longest candidate first) or
`select_zone` (choose from a zone list the provider returns); build the record
with `RecordName::record`. Do not split the record name in a provider: the
shared resolver is what keeps every provider on the same `(zone, rr)` pair and
what makes a delegated subdomain work.

## License

Apache-2.0.
