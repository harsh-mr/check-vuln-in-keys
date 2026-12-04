# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary audience for first impression: **non-technical founders, CTOs, and executives** checking whether their company's website, subdomains, email, and third-party apps use quantum-safe encryption — in plain English, without needing to decode TLS internals — and then handing an actionable Fix Playbook or 1-click AI coding agent prompt to their engineering team.

Secondary audience (one click away via the `Technical` toggle, CLI, and API): **security, infrastructure, and software engineers** verifying RFC 10024 TLS 1.3 ML-KEM key exchange, Certificate Transparency subdomains, DNSSEC/DKIM/MTA-STS, public GitHub keys/repos, and local developer toolchains (`npx quantafeed-pqc-scan`) or exporting CycloneDX 1.6 CBOMs.

## Product Purpose

QuantaFeed (`quantafeed`, `https://www.quantafeed.com`) audits real-world Post-Quantum Cryptography (PQC) readiness against IETF RFC 10024 (TLS 1.3 hybrid ML-KEM) and NSA Cybersecurity Advisory `PP-26-4956` (Dec 2, 2026) / CNSA 2.0 timelines.

Success means a first-time founder or executive lands cold, types their domain, understands within 30 seconds whether their whole company is actually protected (not just a green CDN homepage), gets a transparent 0–100 Quantum Safety Score and Door Map, and leaves with a concrete zero-downtime remediation brief or AI coding agent prompt they can hand straight to their team — while engineers can toggle into raw cryptographic wire proof, run `npx quantafeed-pqc-scan` offline, or compare domains head-to-head.

## Positioning

**Exposing "The CDN Illusion":** ordinary PQC checkers probe only the apex marketing homepage, where Cloudflare/Fastly/Akamai hands out a false sense of security while `api.*`, `auth.*`, `vpn.*`, `mail.*`, email keys, SaaS vendors, and internal repos stay on classical 256-bit ECC. QuantaFeed probes the front door and every discovered address behind it, separates third-party SaaS vendors from owned infrastructure, and turns every gap into copy-paste server recipes and 1-click prompts for Claude Code, Cursor, Codex, Antigravity, and Copilot.

## Operating Context

- **Web workbench (`apps/web`):** React + Vite + Vanilla CSS (no TailwindCSS) served behind `apps/server` (Express/Node with Wave-1 SSR SEO metadata and shell injection in `apps/server/src/static-files.ts`, auto-deployed to Render at `https://www.quantafeed.com`).
- **Views & flows to preserve:**
  - Home landing with universal Omni-Input (`domain`, `@github_user`, `owner/repo`, or local in-browser paste of public SSH keys / JWT / WireGuard configs — private keys are hard-blocked before submission), Door Map example, and calm anti-FUD summary.
  - Streaming Live Domain Report (`?domain=...`) with stable 0–100 Quantum Safety Score (zero mid-scan jitter), `ReportOverview`, `DoorMap`, tabs (TLS & Subdomains, Email & DNS, SaaS Vendors, Local/Repo Layer 2), and `FixPlaybookPanel` (8 stack configs + 1-click AI agent prompts).
  - Head-to-head Compare (`?compare=a,b`), Top-Site Benchmarks Leaderboard (`?view=leaderboard`), and dedicated `Why it matters` NSA PP-26-4956 explainer (`?view=guide`).
  - Extension & Badge modal (`quantafeed-extension.zip` MV3 Chrome extension), JSON import/export, CycloneDX 1.6 CBOM export, print brief stylesheet, `Simple` / `Technical` audience mode toggle, and light/dark theme support.
- **Companion surfaces:** Offline zero-dependency CLI (`npx quantafeed-pqc-scan`, `--ui`, `--sync`), MV3 Chrome extension, and public unauthenticated JSON/OpenAPI/llms.txt endpoints (`/api/scan/domain`, `/api/quick`, `/llms.txt`, `/llms-full.txt`, `/openapi.json`).

## Capabilities and Constraints

- **Calm, anti-FUD voice:** Classical TLS 1.3 (X25519/P-256) is not "hacked today." Upgrading to hybrid ML-KEM is a calm, zero-downtime modernization step against future harvest-now, decrypt-later risk across 2027–2035 compliance milestones.
- **Zero-trust privacy boundary:** Private keys are blocked client-side in the web app and never read by the CLI.
- **Vanilla CSS only** in `apps/web/src/styles/index.css`; preserve all existing functionality, URL routing, SSR SEO markup (`apps/server/src/static-files.ts`), JSON-LD, OpenGraph/manifest metadata, accessibility, print brief support, and passing test suite (`92/92` tests).
- **Non-goal:** No fabricated customer logos, testimonials, paid plans, SLA claims, or invented benchmarks.

## Brand Commitments

- **Name:** `quantafeed` / `QuantaFeed` (`https://www.quantafeed.com`), open-source MIT license (`https://github.com/harsh-mr/check-vuln-in-keys`).
- **Voice:** Clear, authoritative, calm, anti-FUD — visual-first with minimal prose in `Simple` mode, exact wire-level cryptographic metrology on demand in `Technical` mode.
- **Craft bar (user-confirmed):** Sit alongside **Stripe, Cloudflare Radar, Raycast, and Vercel** — ultra-crisp modern software & live data craft with sharp interactive visualizers, architectural 1px precision grids, tabular numerals, and progressive click-to-expand details.
- **Anti-references (user-confirmed):**
  - Must NOT look like generic AI-generated dark-SaaS slop (cyan radial top glow, `Space Grotesk` / `IBM Plex`, translucent neon status pills, verbose marketing walls).
  - Must NOT use gimmicky literal metaphors or cartoon diagrams (no literal door boxes, train/rail tracks, lifted cloud slabs, or retro poster themes).

## Evidence on Hand

- Live RFC 10024 TLS 1.3 wire prober (`packages/core`), real sample/demo report (`acme.example` CDN Illusion demo + live presets for `cloudflare.com`, `stripe.com`, `github.com`), real top-site leaderboard snapshots, real NSA Advisory `PP-26-4956` (Dec 2, 2026) guidance and CNSA 2.0 timeline (`2027–2035`), real 8-stack zero-downtime server recipes and AI agent prompt generator, real downloadable MV3 extension zip (`/quantafeed-extension.zip`).
- **Absences not to fabricate:** No customer testimonials, user counts, press quotes, certifications, or pricing tiers (product is free and open-source).

## Product Principles

1. **Visual-first comprehension, details on demand:** Communicate the score and which doors are safe vs. exposed visually at a glance with minimal prose by default; reveal deep cryptographic findings, configs, and raw wire handshakes cleanly when the user clicks to expand or toggles `Technical`.
2. **Whole-surface honesty over comforting badges:** Expose the gap between a green homepage and unpatched operational doors (`api`, `auth`, `vpn`, `mail`, vendors) without fear-mongering.
3. **Inspection ends in action:** Every finding connects directly to a zero-downtime config recipe or copyable AI coding agent prompt.
4. **Trust earned through restraint and verifiability:** Real live probes, transparent 0–100 scoring math, zero private-key handling, and zero invented marketing claims.

## Accessibility & Inclusion

- WCAG AA contrast across all interactive and status indicators (never rely on color alone for quantum-safe / interim / exposed verdicts).
- Full keyboard navigation (`/` shortcut for universal scan input, accessible tabs, modals, and mode toggles), `0px` horizontal overflow down to 375px mobile viewports, and clean print-brief output.
