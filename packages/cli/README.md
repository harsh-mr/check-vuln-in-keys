# `quantafeed`

[![QuantaFeed Live PQC Status](https://www.quantafeed.com/badge/www.quantafeed.com.svg)](https://www.quantafeed.com/?domain=quantafeed.com)

> **Your homepage looks quantum-safe. Your company isn't.**
>
> Live Web App: [https://www.quantafeed.com](https://www.quantafeed.com) · Source: [github.com/harsh-mr/check-vuln-in-keys](https://github.com/harsh-mr/check-vuln-in-keys)

Zero-dependency **Post-Quantum Cryptography (RFC 10024 ML-KEM)** and **NSA Cybersecurity Advisory PP-26-4956** exposure scanner CLI. Audit your local machine, `~/.ssh/*.pub` keys, codebases, live domains, hidden subdomains, SSH servers, and public GitHub repos — or export a **CycloneDX 1.6 CBOM**.

## Quick Start

Requires **Node.js >= 20**.

```bash
# Offline audit of local tools, ~/.ssh/*.pub keys (never reads private keys), and current repo
npx quantafeed

# Audit a specific directory
npx quantafeed scan ./path/to/repo

# Launch the full interactive Web UI locally on http://127.0.0.1:3001 preloaded with your local audit
npx quantafeed --ui

# Live full-stack domain audit (TLS 1.3 RFC 10024 ML-KEM, subdomains, DNSSEC, MTA-STS, DKIM, SaaS)
npx quantafeed domain cloudflare.com

# Live SSH port-22 KEXINIT PQC probe (mlkem768x25519-sha256, sntrup761x25519, ssh-mldsa*)
npx quantafeed ssh github.com

# Audit GitHub public SSH keys or a public GitHub repository
npx quantafeed github @torvalds
npx quantafeed github owner/repo

# Export CycloneDX 1.6 Cryptography Bill of Materials (CBOM)
npx quantafeed --cbom -o cbom.cdx.json

# CI/CD gate (exits 2 on exposure, 3 on inconclusive; pass --allow-inconclusive to opt out)
npx quantafeed domain example.com --ci --fail-on exposed

# Instant offline demo (no network required)
npx quantafeed --demo
```

## Privacy Guarantee

- **Offline by default:** `npx quantafeed` makes zero network calls when auditing local tools, public SSH keys, and repositories.
- **Private keys are never read:** Only `.pub` public keys and config files are inspected; private key files (`id_*`, `*.key`, PEM private key blocks) are skipped and refused by both the CLI and `--sync` bridge.
- **Loopback-only local UI:** `npx quantafeed --ui` binds strictly to `127.0.0.1` with anti-DNS-rebinding `Host` and same-origin `Origin` checks.

## License

MIT
