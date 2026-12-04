# QuantaFeed (`quantafeed`)

[![QuantaFeed Live PQC Status](https://www.quantafeed.com/badge/www.quantafeed.com.svg)](https://www.quantafeed.com/?domain=quantafeed.com)

> **Your CDN is quantum-ready. Your company isn't.**
>
> **Live App:** [https://www.quantafeed.com](https://www.quantafeed.com)

`quantafeed` is an open-source, full-stack **Post-Quantum Cryptography (PQC)** and **NSA PP-26-4956** exposure scanner with both **Simple (plain English)** and **Technical** modes. It pairs a zero-install Web App, a Manifest V3 browser extension, and an offline-first CLI (`npx quantafeed-pqc-scan`) backed by a pure TypeScript, zero-native-dependency scanning engine.

---

## Why `quantafeed`? (The CDN Illusion & NSA PP-26-4956)

On **December 2, 2026**, the NSA published Cybersecurity Advisory **PP-26-4956** (*"Immediate Actions to Push Toward Post-Quantum"*) alongside the ONCD/NSA/CISA joint statement on frontier AI cryptanalysis disclosures—tightening the timeline ahead of the **January 1, 2027 CNSA 2.0** transition:

- **Flagged / Exposed (`PP_26_4956_EXPOSED`):** 256-bit ECC (`P-256` / `X25519` / `Ed25519`), RSA `< 3072` (with RSA-2048 legacy-only), DSA, DH `< 3072`, pairing-based curves (`BLS12-381`, `BN254`), and TLS 1.2 or older without TLS 1.3 PQC.
- **Interim Stopgap (`CNSA_1_INTERIM`):** `P-384` / `P-521`, RSA `>= 3072`, DH `>= 3072`, AES-256, SHA-384.
- **Quantum-Ready (`RFC_10024_HYBRID` / `CNSA_2_READY`):** TLS 1.3 hybrid key exchange per IETF **RFC 10024** (`X25519MLKEM768` `0x11ec`, `SecP256r1MLKEM768` `0x11eb`, `SecP384r1MLKEM1024` `0x11ed`) or pure `MLKEM1024` (`0x0202`); OpenSSH 10.0+ `mlkem768x25519-sha256` KEX & OpenSSH 10.6 `ssh-mldsa44-ed25519`.

Existing website-only PQC checkers create **The CDN Illusion**: your marketing homepage behind Cloudflare, Fastly, or Vercel passes with `X25519MLKEM768`, while your real operational attack surface—`api.*`, `auth.*`, `vpn.*`, `mail.*`, DNSSEC (`Alg 13`/`15`), DKIM keys, SaaS operational endpoints, developer SSH keys, WireGuard tunnels without `PresharedKey`, JWT `ES256` signers, Nginx configs, and Terraform ALBs—remains exposed on classical 256-bit ECC.

`quantafeed` audits **both layers** and gives you copy-paste fixes and a **CycloneDX 1.6 CBOM**.

---

## What It Checks

### Layer 1 — External Surface (Web App, API & Extension)
- **Raw Wire TLS 1.3 RFC 10024 Prober:** Crafts real TLS 1.3 `ClientHello` packets in pure TypeScript with valid FIPS 203 ML-KEM encapsulation keys, parses `ServerHello` and `HelloRetryRequest`, detects middlebox drops honestly (`INCONCLUSIVE`, never false-failing), inspects full X.509 certificate chains, and prints exact `openssl s_client` reproduction commands.
- **Subdomain & Shadow Endpoint Discovery:** Fast parallel high-value probes (`api.`, `auth.`, `sso.`, `vpn.`, `mail.`, `admin.`, `staging.`) plus Certificate Transparency logs (`crt.sh` / Cert Spotter fallback) to expose the exact gap between your CDN front door and your real company surface.
- **Email Transport & DNSSEC:** DNS-over-HTTPS `DNSKEY` algorithm & `AD` validation, MTA-STS policy inspection, DANE/TLSA records, DKIM `p=` SPKI key size decoding, SPF/DMARC, and opportunistic MX `STARTTLS` (with honest Port-25 egress detection).
- **Login Token Signing (OIDC / OAuth JWKS):** Finds the domain's sign-in metadata (`/.well-known/openid-configuration`, then RFC 8414 `oauth-authorization-server`) on the apex and `login.`/`auth.`/`sso.`/`id.`/`accounts.`/`account.`/`identity.` subdomains, fetches each `jwks_uri` over an SSRF-pinned HTTPS client, and grades every published key (RSA size, `P-256`/`P-384`, `Ed25519`, ML-DSA). A quantum attacker who derives a signing key can forge logins for any user, so ES256 / RSA-2048 token signers are flagged even when TLS is hybrid PQC. Any JWKS that publishes private or shared-secret key material is flagged critical (values are never stored).
- **Passive SaaS Vendor Stack:** Fingerprints SaaS dependencies from public DNS signals and live-probes their **actual operational API/auth endpoints** (e.g. `api.stripe.com`, `login.microsoftonline.com`, `api.github.com`), with 1-click NSA/CISA-aligned vendor inquiry drafts.
- **In-Browser Crypto Paste Inspector (100% Local):** Paste an SSH public key, JWT, X.509 PEM, or WireGuard `wg0.conf` directly into the browser—parsed entirely client-side with an automatic **Private Key Shield**.
- **Actionable Fix Playbook & AI Coding Agent Prompts:** Every scan includes tailored quick-win score steps, 8 copy-paste stack recipes (Cloudflare, Nginx, AWS ALB/CloudFront, Caddy, Envoy, HAProxy, Go 1.24+, DNS/MTA-STS) with live `openssl s_client` verification commands, and 1-click remediation prompts for Claude Code, Cursor, Codex, Antigravity, or Copilot (`FIX_QUANTUM_<domain>.md`).
- **AI Agent & Search Discoverability:** Machine-readable [`/llms.txt`](https://www.quantafeed.com/llms.txt), [`/llms-full.txt`](https://www.quantafeed.com/llms-full.txt), and OpenAPI 3.1 [`/openapi.json`](https://www.quantafeed.com/openapi.json), plus `Accept: text/markdown` content negotiation on `/` and zero-auth JSON scanning (`GET /api/scan/domain?domain=<host>&format=json`).
- **GitHub Public Audits:** Inspect any `@username`'s public keys (`github.com/<user>.keys`) or scan any public `owner/repo` tarball directly from the browser or CLI.

### Layer 2 — Local Machine, `~/.ssh` & Codebase (`npx quantafeed-pqc-scan`)
- **Offline by Default:** Audits installed toolchains (`openssl`, `ssh`, `curl`, `node`, `go`, `python3`, `nginx`, `caddy`, `envoy`, `haproxy`, `gpg`), `~/.ssh/*.pub` + `~/.ssh/config`, and IaC/codebases (Nginx, Caddy, HAProxy, Envoy, Terraform, Kubernetes/cert-manager, WireGuard, JWT `ES256`/`EdDSA`/`RS256`, pairing crypto libs, Dockerfiles).
- **Live SSH KEXINIT Probe:** `quantafeed ssh <host>` connects over raw TCP and parses RFC 4253 `SSH_MSG_KEXINIT` to check `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and `ssh-mldsa*`.
- **Seamless Layer 1 ↔ Layer 2 Bridge:**
  1. `npx quantafeed-pqc-scan --ui` — Launches the full Web UI locally on `http://127.0.0.1:3001` pre-loaded with your machine & repo audit.
  2. `npx quantafeed-pqc-scan --sync <CODE>` — Displays a mandatory **Pre-Upload Privacy Manifest** before pushing non-secret metadata into an ephemeral in-memory browser session via SSE.
  3. `npx quantafeed-pqc-scan --json -o quantafeed-report.json` — Drag and drop the JSON file directly into the Web App (100% browser-local merge, zero upload).

---

## Quick Start

### 1. Run the Full-Stack Web App + API Locally

Requires **Node.js >= 20** (Node 22+ recommended) and **pnpm >= 9**.

```bash
pnpm install
pnpm dev
```

- Web UI: `http://127.0.0.1:5173` (proxies `/api` and `/badge` to `:3001`)
- API Server: `http://127.0.0.1:3001`

To build everything for production:

```bash
pnpm build
pnpm --filter @quantafeed/server start
```

### 2. Run the CLI (`npx quantafeed-pqc-scan`)

```bash
# Offline audit of local tools, ~/.ssh public keys, and current repository
npx quantafeed-pqc-scan

# Scan a specific local directory
npx quantafeed-pqc-scan scan ./path/to/repo

# Launch local Web UI on 127.0.0.1:3001 pre-loaded with local findings
npx quantafeed-pqc-scan --ui
npx quantafeed-pqc-scan --ui --port 3100

# Live full-stack domain audit (streams progress + CDN Illusion split banner)
npx quantafeed-pqc-scan domain cloudflare.com

# Instant offline demo (no network required)
npx quantafeed-pqc-scan --demo
npx quantafeed-pqc-scan domain acme.example --demo

# Live SSH port-22 KEXINIT PQC probe
npx quantafeed-pqc-scan ssh github.com
npx quantafeed-pqc-scan ssh bastion.example.com --port 2222

# Audit GitHub user SSH keys OR a public GitHub repo tarball
npx quantafeed-pqc-scan github @torvalds
npx quantafeed-pqc-scan github owner/repo

# Push local metadata to an open browser tab (shows Pre-Upload Privacy Manifest first)
npx quantafeed-pqc-scan --sync PQ-7K9M
npx quantafeed-pqc-scan --sync PQ-7K9M --server http://localhost:3001

# CI / CD Pipeline Gate (exits with code 2 on threshold breach) + CycloneDX 1.6 CBOM
npx quantafeed-pqc-scan --ci --fail-on exposed --cbom --out cbom.json
npx quantafeed-pqc-scan domain yourcompany.com --ci --fail-on interim --json --out report.json

# Live probes (domain/ssh) fail closed: exit code 3 when nothing could be verified
# (timeout, DNS failure, middlebox drop). Opt out explicitly if you must:
npx quantafeed-pqc-scan domain yourcompany.com --ci --allow-inconclusive
```

When running directly inside this monorepo before publishing to npm:

```bash
pnpm cli -- --help
pnpm cli -- --demo
pnpm cli -- --ui
```

### 3. Load the Chrome / Brave / Arc / Edge Browser Extension

`packages/extension` is a zero-build Manifest V3 extension that displays a live toolbar badge (`PQ+`, `PQ`, `384`, `256`) for the active site and X-rays every third-party background hostname the page contacts:

1. Start the local API server (`pnpm dev` or `npx quantafeed-pqc-scan --ui`).
2. Open `chrome://extensions` (or `brave://extensions`, `edge://extensions`).
3. Enable **Developer mode** in the top-right corner.
4. Click **Load unpacked** and select `packages/extension` from this repository.
5. Pin **quantafeed** to your toolbar. Click the badge on any tab to inspect third-party background servers or jump straight into the full company report.

### 4. Embed a Live SVG Status Badge

Add a live PQC readiness badge to any `README.md` or Trust Center:

```markdown
[![PQC Status](http://localhost:3001/badge/yourcompany.com.svg)](http://localhost:5173/?domain=yourcompany.com)
```

---

## Privacy & Security Guarantees

- **Offline by Default:** Running `npx quantafeed-pqc-scan` performs zero outbound network requests and emits zero telemetry.
- **Private Keys Are NEVER Read:** The local `~/.ssh` scanner only reads `*.pub`, `authorized_keys`, and `config` (redacting `HostName` values). Private key files (e.g. `id_ed25519`, `id_rsa`) are never opened—`quantafeed` only reports the filename so you can inspect it yourself with `ssh-keygen -lf`.
- **Repository Scans Redact Key Material:** The codebase scanner never walks credential stores (`.ssh`, `.gnupg`, `.aws`, `.azure`, `.gcloud`, `.docker`, `.password-store`), reports conventional `id_*` key files by name without opening them, and blanks the body of any PEM/OpenSSH private key block (including JSON-escaped keys in service-account files) before rules or snippets see it. Code findings carry the file path, line number and a short (≤140 char) source snippet.
- **In-Browser Private Key Shield:** Pasting any `-----BEGIN *PRIVATE KEY-----` block into the Web App is intercepted immediately on input/paste, scrubbed from the buffer locally, and never sent over the network.
- **Pre-Upload Privacy Manifest (`--sync`):** Before `npx quantafeed-pqc-scan --sync <code>` transmits anything, it displays an explicit count (`X tools · Y public keys · Z code findings · 0 private keys`) and requires explicit `[y/N]` confirmation (or `--yes`). The sync bridge stores records in RAM only with a 30-minute TTL, a 200-entry cap, and zero disk persistence, rejecting any payload containing private key headers.
- **Local-Only `--ui` Binding:** `npx quantafeed-pqc-scan --ui` always binds strictly to `127.0.0.1` so local machine findings are never exposed on the LAN. It only answers to loopback `Host` names (blocking DNS rebinding) and refuses cross-origin requests from other websites, so a page you visit cannot read your local audit.
- **Rate Limiting Behind Proxies:** The API server keys rate limits on the socket address. When deployed behind reverse proxies, set `TRUST_PROXY_HOPS` to the number of proxies so the client IP is read from the right-most (proxy-appended) `X-Forwarded-For` entry; client-supplied entries are never trusted.
- **SSRF Protection:** All live domain and endpoint probes validate RFC 1123 public hostnames, resolve DNS once, block private/loopback/link-local/CGNAT/ULA/IPv4-mapped IPv6 ranges, and pin the socket to the verified IP.
- **Respects `NO_COLOR`:** Terminal output automatically disables ANSI colors when `NO_COLOR` is set, `--no-color` is passed, or `--json`/`--cbom` is active.

---

## Architecture

```text
check-vuln-in-keys/
├── packages/
│   ├── core/          # @quantafeed/core — Pure-TS TLS 1.3 RFC 10024 wire prober, ASN.1 DER,
│   │                  #   SSH KEXINIT, SMTP STARTTLS, DNS/Email/SaaS discovery, local/repo
│   │                  #   scanners, browser-safe paste inspector, CycloneDX 1.6 CBOM, SVG badges
│   ├── cli/           # quantafeed — Zero-dep CLI (`npx quantafeed-pqc-scan`), ANSI tables, CI gates,
│   │                  #   privacy-manifest `--sync`, and built-in `127.0.0.1` `--ui` server
│   └── extension/     # Manifest V3 Chrome/Brave/Arc/Edge extension (hostnames-only X-Ray)
└── apps/
    ├── server/        # @quantafeed/server — Hono + @hono/node-server REST/SSE API, token-bucket
    │                  #   rate limiting, ephemeral sync bridge, SVG badges & static SPA serving
    └── web/           # @quantafeed/web — React + Vite editorial UI ("Swiss Cryptographic Metrology Lab")
```

### HTTP API Endpoints (`apps/server`)

| Method & Path | Description |
| --- | --- |
| `GET /api/health` | Server health, version, mode (`live` \| `local-ui`), and `hasLocalPreload` flag |
| `GET /api/scan/domain?domain=<host>&demo=<0\|1>` | Live Server-Sent Events (`event: scan`) streaming `ScanEvent` telemetry (including `identity` login-token results) & final `ExposureReport` |
| `GET /api/quick?host=<host>` | Cached single-host TLS PQC probe (`QuickHostResult`) for extension & badges |
| `POST /api/quick/batch` | Parallel batch quick probe for up to 15 unique hosts (`{ hosts: string[] }`) |
| `GET /api/scan/github-user?user=<username>` | Public SSH key audit of `github.com/<user>.keys` |
| `GET /api/scan/github-repo?repo=<owner/repo>` | Public GitHub repository tarball cryptographic audit |
| `GET /api/compare?a=<domainA>&b=<domainB>` | Side-by-side PQC comparison of two domains |
| `GET /api/demo/:id` | Offline demo reports (`acme` → `acme.example`, `cloudflare`, `gov-cnsa`); demo data uses RFC 2606 reserved names so it never shadows a real domain |
| `GET /api/leaderboard` | Curated CDN Illusion benchmark leaderboard |
| `GET /api/local-preload` | Preloaded `LocalAndRepoAudit` when running via `npx quantafeed-pqc-scan --ui` |
| `POST /api/sync/:code` | Store ephemeral CLI audit in memory (30-min TTL, code `^[A-Z0-9-]{4,12}$`) |
| `GET /api/sync/:code` | Poll ephemeral sync slot |
| `GET /api/sync/:code/stream` | SSE stream pushing `{ type: 'synced', audit }` the moment CLI posts |
| `GET /badge/:domain.svg` | Live cacheable `image/svg+xml` PQC readiness badge |

---

## Development & Testing

```bash
pnpm typecheck
pnpm test
pnpm build
```
