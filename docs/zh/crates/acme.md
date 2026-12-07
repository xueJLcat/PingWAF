# Pingap ACME

为 [Pingap](https://github.com/vicanso/pingap) 从 Let's Encrypt 自动获取 TLS 证书。

Pingap 可自行申请与续期证书：声明域名后，后台服务下单、校验并安装证书，并在过期前续期。支持 HTTP-01 与 DNS-01；DNS-01 使通配符证书成为可能。

## HTTP-01

最简单的方式。Pingap 必须可从公网在 80 端口访问，且域名解析到本机。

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

Pingap 在 `/.well-known/acme-challenge/<token>` 自行提供 challenge。若配置中没有任何 server 监听 80，会自动添加名为 `lets encrypt` 的监听器——无需手写。

一条命令快速启动在无配置文件时做同样的事：

```bash
pingap --domain=pingap.io --upstream=192.168.1.1:3000
```

## DNS-01

通配符所需，以及 80 端口公网不可达的主机。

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
| `ali` | 阿里云 DNS | `https://alidns.aliyuncs.com?access_key_id=xxx&access_key_secret=xxx` |
| `cf` | Cloudflare | `https://api.cloudflare.com?token=xxx` |
| `huawei` | 华为云 DNS | `https://dns.{region}.myhuaweicloud.com?access_key_id=xxx&access_key_secret=xxx` |
| `tencent` | DNSPod / 腾讯云 | `https://dnspod.tencentcloudapi.com?access_key_id=xxx&access_key_secret=xxx` |
| `he` | Hurricane Electric | `https://dns.he.net?username=$ENV:HE_Username&password=$ENV:HE_Password` |
| `manual` 或未设 | — | 无 API。TXT 记录记入日志，需自行添加。 |

规范名称是 `ali` 与 `cf`；早期文档用过 `aliyun`、`cloudflare`，作为别名仍可接受。其他任何值会被 `pingap -t` 拒绝，而不是静默回退到 manual 任务、等待没人会添加的 TXT。

`dns_service_url` 中任意值可写成 `$ENV:NAME` 并从环境读取，密钥不必进配置文件。

Hurricane Electric 使用 dns.he.net 的账户登录密码。请使用专用账户，并优先使用
`$ENV:HE_Password`。启用双重验证（2FA）的账户无法使用此表单登录。
`dns_service_url` 中直接填写的密码会以明文存入配置文件或 etcd，也可能出现在备份中。
在托管模式下，字面密码还会写入控制面的 `acme_dns_config` 并发送给签发 agent。
该提供商依赖 dns.he.net 的 HTML 表单，仅提供尽力支持，页面变更可能使其失效。

提供商添加 `_acme-challenge` TXT、等待校验后删除。

记录名与其所属 zone 只在公共模块（`dns_zone.rs`）解析，不再按第一个点截断。公共后缀列表给出候选 zone——`_acme-challenge.mh.example.com` 对应 `mh.example.com` 与 `example.com`——再由提供商选择其实际托管的最长 zone。因此 `*.mh.example.com` 在 `example.com` 或 `mh.example.com` 为托管 zone 时都能正确签发：

| 实际托管 Zone | `DomainName` / Zone | `RR` / 记录名 |
| --- | --- | --- |
| `example.com` | `example.com` | `_acme-challenge.mh` |
| `mh.example.com` | `mh.example.com` | `_acme-challenge` |

阿里云与腾讯云根据服务商返回的“域名不存在”错误逐级探测，已有凭据无需额外权限；Cloudflare 与华为云逐个查询候选 zone。全部候选都不匹配时，错误信息会给出提供商、记录名、尝试过的候选以及服务商已知的 zone。配置与凭据格式不变。

`manual`（或空提供商）时 challenge 每个进程启动只尝试一次，因为没有可轮询的对象；完整记录名与 TXT 值记入日志，TXT 值同时写入 storage 类别，一天后由每小时的清扫删除。

## 证书配置

| Key | Type | Description |
| --- | --- | --- |
| `domains` | string | 逗号分隔的域名列表 |
| `acme` | string | `lets_encrypt` 以启用 ACME |
| `dns_challenge` | bool | 使用 DNS-01 而非 HTTP-01 |
| `dns_provider` | string | `ali`、`cf`、`huawei`、`tencent`、`he`、`manual` |
| `dns_service_url` | string | 提供商端点与凭据 |
| `buffer_days` | int | 过期前多少天续期 |
| `is_default` | bool | SNI 无匹配时使用该证书 |

`buffer_days` 是续期余量：`30` 时，90 天的 Let's Encrypt 证书在第 60 天续期。

## 证书存哪里

签发的证书经配置存储写回，因此：

- **etcd**：共享后端的每个实例自动拿到新证书。只需其中一个实例下单。
- **文件** 存储：证书落在配置目录。
- **快速启动**：证书持久化到 `~/.pingap/acme/<domains>.toml`（仅属主可读），下次启动恢复。

HTTP-01 challenge 令牌也经配置存储往返，因此 ACME 需要可写后端。令牌保存时带 `created_at` 时间戳并每小时清扫一次：超过 **7 天订单寿命加 1 天** 的令牌会被删除，令牌不再在存储类别里无限堆积。

ACME 账号也存在那里：storage 类别的 `lets_encrypt_account` 条目（对 staging CA 是 `lets_encrypt_staging_account`），之后每次下单、共享后端的任一实例都复用它。原来每次下单都注册一个新账号，而 Let's Encrypt 对此按 IP 限流；存下的账号不再可用时会换新的。该条目保存账号私钥，和证书条目保存 `tls_key` 一样。

## 环境变量

| Variable | Effect |
| --- | --- |
| `PINGAP_DISABLE_ACME` | 设为 `1`/`true`/`yes`/`on` 时跳过 ACME 后台任务；80 端口监听器仍会创建，但不再拦截 challenge 路径。`false`/`0` 等保持启用。 |
| `PINGAP_ACME_STAGING` | 设为 `1`/`true`/`yes`/`on`/`staging` 时使用 Let's Encrypt staging 目录和独立账号；未设置、`production` 或其他值保持生产环境。仅用于测试，staging 证书不被客户端信任。 |

适合预发或测试：其余配置行为一致，但不联系 Let's Encrypt。

## 速率限制

Let's Encrypt 对同一域名集合允许**每周 5 张重复证书**。切勿在重启或部署脚本中删除已持久化证书；临时容器若丢失配置目录要特别小心——崩溃循环可在几分钟内耗尽周配额。

## 添加 DNS 提供商

实现 `AcmeDnsTask`：

```rust
#[async_trait]
pub trait AcmeDnsTask: Sync + Send {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()>;
    /// Called when the challenge is over; removes the record added above.
    async fn done(&self) -> Result<()>;
}
```

然后在 `lets_encrypt.rs` 的 match 中接入提供商名。最小现有示例见 `dns_cf.rs`。

## 许可证

Apache-2.0。
