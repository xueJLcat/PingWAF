import type { IntroContent } from "../schema";

const intro = {
  meta: {
    title: "PingWAF — Distributed Web Application Firewall on Pingora",
    description:
      "Open-source WAF built on pingap and Cloudflare Pingora: one control plane, many edge agents, semantic attack detection, CC and bot defense, automatic TLS and an embedded console.",
  },
  hero: {
    badges: ["Apache-2.0", "Rust · Pingora", "Self-hosted"],
    title: "Cloudflare-class protection for",
    titleAccent: "infrastructure you own",
    lead: "PingWAF is a distributed, centrally controlled Web Application Firewall. Define sites, rules and policies once in the control plane; every edge agent enforces them within seconds — no reload, no downtime.",
    primary: { label: "Start in 5 minutes", path: "/quickstart/" },
    secondary: { label: "Read the docs", path: "/docs/" },
    stats: [
      { value: "Self-hosted", label: "Cloudflare-class protection on infrastructure you own" },
      { value: "Hybrid cloud", label: "Central control plane, distributed edge agents" },
      { value: "Enterprise", label: "Multi-site, multi-team and audit-ready" },
    ],
    pills: [
      { icon: "shield-check", text: "SQLi · XSS · RCE · traversal" },
      { icon: "refresh", text: "Rules pushed in seconds" },
      { icon: "lock", text: "Post-quantum TLS (X25519MLKEM768)" },
    ],
    visual: {
      alt: "An animated PingWAF console showing live requests, blocked attacks, agent health, cache hit rate and a traffic waveform",
    },
  },
  proof: [
    {
      value: "Open & free",
      label: "Truly open source, truly free",
      note: "No feature gates, fully customisable; no per-request pricing or vendor lock-in.",
    },
    {
      value: "Rust",
      label: "Memory-safe data plane",
      note: "Built on Cloudflare's Pingora, proven at massive scale and built for stability.",
    },
    {
      value: "AI-native",
      label: "Native MCP support, built-in agent",
      note: "Ships with skills and a read-only default, ready to use.",
    },
    {
      value: "PQC",
      label: "Post-quantum cryptography",
      note: "TLS 1.3 with X25519MLKEM768, ready for the quantum transition.",
    },
    {
      value: "96.6%",
      label: "Attack interception (effective)",
      note: "638 decidable samples; 0.06 % benign affected.",
    },
  ],
  architecture: {
    eyebrow: "Architecture",
    title: "One control plane, many edge agents",
    lead: "The control plane is the single source of truth for configuration. Agents only carry traffic and enforce policy, so you can scale the data plane without touching state.",
    points: [
      {
        title: "The control plane owns state",
        body: "Sites, rules, certificates and configuration versions live in PostgreSQL behind an Axum REST API, a tonic gRPC service and the embedded console.",
      },
      {
        title: "Agents enforce at the edge",
        body: "Each agent keeps a disk-backed rule cache and keeps serving with the last known policy even when the control plane is unreachable.",
      },
      {
        title: "Changes land without a reload",
        body: "SyncRules pushes a new bundle over the existing bidirectional stream; agents swap it in memory while requests keep flowing.",
      },
    ],
    diagram: {
      lanes: [
        {
          label: "Clients",
          nodes: [{ title: "Browser / API client", meta: "HTTPS" }],
        },
        {
          label: "Data plane · agent",
          nodes: [
            { title: "Edge agent A", meta: ":80 / :443", accent: true },
            { title: "Edge agent B", meta: ":80 / :443", accent: true },
          ],
        },
        {
          label: "Control plane · server",
          nodes: [
            { title: "REST + dashboard", meta: ":9080" },
            { title: "gRPC ControlPlane", meta: ":9090" },
            { title: "PostgreSQL", meta: "SeaORM" },
            { title: "Elasticsearch", meta: "optional" },
          ],
        },
        {
          label: "Origin",
          nodes: [{ title: "Upstream pools", meta: "HTTP / HTTPS" }],
        },
      ],
      links: [
        "HTTP / HTTPS",
        "gRPC bidi streams · Heartbeat · ShipLogs · SyncRules",
        "proxied requests",
      ],
    },
    link: { label: "How the control plane works", path: "/docs/architecture/" },
  },
  capabilities: {
    eyebrow: "Capabilities",
    title: "Defense in depth, off by default",
    lead: "Every protection ships disabled and is enabled per site, so nothing changes your traffic behaviour until you ask it to.",
    items: [
      {
        icon: "shield",
        title: "Semantic WAF engine",
        body: "Signature and heuristic detection for SQL injection, XSS, RCE, path traversal and command injection.",
        points: [
          "libinjection heuristics + Aho-Corasick matching",
          "Cloudflare-style expression rules",
          "Pass / Monitor / Block / Challenge verdicts",
        ],
        link: { label: "WAF engine", path: "/features/#waf-engine" },
      },
      {
        icon: "bot",
        title: "CC & bot defense",
        body: "Absorb floods and separate real browsers from scripts with layered challenges.",
        points: [
          "JavaScript 5-second shield and proof of work",
          "HMAC-signed clearance cookies",
          "Verified-bot allow list per site",
        ],
        link: { label: "CC & bot defense", path: "/features/#cc-bot" },
      },
      {
        icon: "key",
        title: "Access control",
        body: "Decide who reaches the origin by address, region and request dimension.",
        points: [
          "IP rules with CIDR and CSV import",
          "Geo blocks by country and ASN",
          "Rate limits per IP, host, path or header",
        ],
        link: { label: "Access control", path: "/features/#access-control" },
      },
      {
        icon: "route",
        title: "Traffic & caching",
        body: "Route, balance and cache without leaving the console.",
        points: [
          "Origin pools with five balancing strategies",
          "Prefix, exact and regex routes",
          "Edge cache with quotas and SWR",
        ],
        link: { label: "Traffic & caching", path: "/features/#traffic-caching" },
      },
      {
        icon: "lock",
        title: "TLS & certificates",
        body: "Certificates issued at the edge and visible from one place.",
        points: [
          "ACME HTTP-01 and DNS-01 with renewal",
          "Per-site certificate status in heartbeats",
          "mTLS issuance and instant revocation",
          "Post-quantum key exchange (X25519MLKEM768)",
        ],
        link: { label: "TLS & certificates", path: "/features/#tls" },
      },
      {
        icon: "activity",
        title: "Observability & console",
        body: "Every request is auditable, and every configuration change is reversible.",
        points: [
          "Request logs in Elasticsearch with WAL buffering",
          "Raw request/response capture for replay",
          "Config versioning with diff and rollback",
        ],
        link: { label: "Observability", path: "/features/#observability" },
      },
    ],
    link: { label: "All capabilities", path: "/features/" },
  },
  showcase: {
    eyebrow: "Inside the console",
    title: "Operations without a separate stack",
    lead: "The dashboard is compiled into the binary, so what you see is what the control plane knows.",
    scenes: [
      {
        id: "waf",
        caption: "WAF rules and CC challenges are configured per site.",
        alt: "PingWAF site protection page with WAF rule tabs and challenge settings",
      },
      {
        id: "logs",
        caption: "Request logs carry the verdict, score and matched rule.",
        alt: "PingWAF request log list with verdicts and matched rules",
      },
      {
        id: "tls",
        caption: "Certificate status and ACME events for each site.",
        alt: "PingWAF site TLS page with certificate status and ACME events",
      },
    ],
  },
  quickstart: {
    eyebrow: "Quick start",
    title: "From zero to a protected site",
    lead: "The bundled compose file starts the control plane, an agent and PostgreSQL. Sign in, add a site, and the edge starts enforcing.",
    steps: [
      { title: "Start the stack", body: "docker compose up -d pulls the published image and starts PostgreSQL." },
      { title: "Sign in", body: "Open https://localhost:9080 and use the seeded admin account." },
      { title: "Add a site", body: "Point a hostname at the agent and enable protections per site." },
    ],
    terminal: {
      title: "bash — pingwaf",
      lines: [
        "$ git clone https://github.com/shuaiZend/PingWAF.git",
        "$ cd PingWAF && docker compose up -d",
        "control plane  https://localhost:9080",
        "agent          :80 / :443",
        "postgres       :5432",
      ],
    },
    primary: { label: "Full quick start", path: "/quickstart/" },
    secondary: { label: "Deployment guide", path: "/docs/deployment/" },
  },
  cta: {
    title: "A WAF you can read, audit and own",
    lead: "Every rule, verdict and log line stays in your infrastructure — under a license that lets you change any of it.",
    primary: { label: "Get started", path: "/quickstart/" },
    secondary: { label: "Star on GitHub", path: "https://github.com/shuaiZend/PingWAF" },
  },
} satisfies IntroContent;

export default intro;
