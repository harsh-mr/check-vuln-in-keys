/**
 * Frontend catalog of QuantaFeed's clean-path micro-tools (`/tools/*`) and
 * per-finding remediation guides (`/fix/*`), kept in lockstep with
 * `apps/server/src/seo-catalog.ts` for seamless SSR -> SPA hydration.
 */

import type { ScanTab } from '../components/Sidebar';

export interface WebFaqItem {
  q: string;
  a: string;
}

export type ToolInteractionMode = 'domain' | 'paste' | 'mta_sts' | 'cbom' | 'ssh';

export interface WebToolPage {
  slug: string;
  path: string;
  name: string;
  shortName: string;
  title: string;
  description: string;
  h1: string;
  lead: string;
  mode: ToolInteractionMode;
  targetScanTab?: ScanTab;
  pastePlaceholder?: string;
  pasteSample?: string;
  pasteSampleLabel?: string;
  cliExample: string;
  whatItChecks: string[];
  faqs: WebFaqItem[];
  relatedFixSlugs: string[];
}

export interface WebFixPage {
  slug: string;
  path: string;
  stack: string;
  title: string;
  description: string;
  h1: string;
  summary: string;
  symptom: string;
  configSnippet: string;
  verifyCmd: string;
  faqs: WebFaqItem[];
  relatedToolSlug: string;
}

const SAMPLE_JWT =
  'eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImF1dGgtMjAyNi0wNiJ9.eyJzdWIiOiJ1c2VyXzQ5NTYiLCJpc3MiOiJodHRwczovL2F1dGguYWNtZS5leGFtcGxlIiwiZXhwIjoxNzk2NDAwMDAwfQ.cXVhbnRhZmVlZF9zYW1wbGVfc2lnbmF0dXJl';

const SAMPLE_SSH_PUB =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl devops@acme.example';

const SAMPLE_WIREGUARD = `[Interface]
Address = 10.10.0.2/24
ListenPort = 51820

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 10.10.0.0/24
Endpoint = vpn.acme.example:51820`;

const SAMPLE_PEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEr8t9p1G1sH5bT1sH5bT1sH5bT1sH
5bT1sH5bT1sH5bT1sH5bT1sH5bT1sH5bT1sH5bT1sH5bT1sH5bT1sH5bTQ==
-----END PUBLIC KEY-----`;

export const WEB_TOOL_PAGES: readonly WebToolPage[] = [
  {
    slug: 'ssl-tls-checker',
    path: '/tools/ssl-tls-checker',
    name: 'SSL / TLS 1.3 & Post-Quantum Checker',
    shortName: 'SSL / TLS & PQC',
    title: 'Free SSL / TLS 1.3 & Post-Quantum (X25519MLKEM768) Checker — QuantaFeed',
    description:
      'Test any website or API endpoint for TLS 1.3, X25519MLKEM768, ML-KEM-1024, TLS 1.2 downgrade risk, and X.509 certificate chains in seconds.',
    h1: 'Free SSL / TLS 1.3 & Post-Quantum Checker',
    lead: 'Run a raw-wire TLS 1.3 ClientHello handshake to verify X25519MLKEM768 (RFC 10024), MLKEM1024 (CNSA 2.0), certificate chain strength, and hidden subdomains.',
    mode: 'domain',
    targetScanTab: 'tls',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'Live TLS 1.3 wire negotiation (MLKEM1024 0x0202, SecP384r1MLKEM1024 0x11ed, X25519MLKEM768 0x11ec, or classical X25519/P-256).',
      'TLS 1.2 downgrade availability and honest middlebox drop detection.',
      'Full X.509 certificate chain key sizes and signature algorithms.',
      'Copy-paste openssl s_client verification and server fix diffs.',
    ],
    faqs: [
      {
        q: 'How is QuantaFeed different from Qualys SSL Labs?',
        a: 'QuantaFeed adds live RFC 10024 ML-KEM post-quantum wire probing, Certificate Transparency subdomain discovery (exposing The CDN Illusion), OIDC/JWKS login token checks, email DNS checks, and copy-paste remediation diffs in under 30 seconds.',
      },
      {
        q: 'What does X25519MLKEM768 mean?',
        a: 'X25519MLKEM768 (IETF RFC 10024) combines classical X25519 with NIST FIPS 203 ML-KEM-768 so encrypted traffic captured today cannot be decrypted later by a quantum computer.',
      },
    ],
    relatedFixSlugs: [
      'enable-x25519mlkem768-nginx',
      'cloudflare-origin-post-quantum-tls',
      'aws-alb-cloudfront-post-quantum-tls',
      'tls-1-2-downgrade-exposure',
    ],
  },
  {
    slug: 'jwt-inspector',
    path: '/tools/jwt-inspector',
    name: 'JWT Decoder & Quantum Risk Inspector',
    shortName: 'JWT Inspector',
    title: 'Free Local JWT Decoder & Post-Quantum Algorithm Checker (ES256 / RS256) — QuantaFeed',
    description:
      'Decode and audit JSON Web Tokens (JWT) 100% locally in your browser with Private Key Shield.',
    h1: '100% Local JWT Decoder & Quantum-Safety Inspector',
    lead: 'Paste any JWT below — decoded 100% in your browser (zero upload) to inspect header alg, claims, and NSA PP-26-4956 signing exposure.',
    mode: 'paste',
    pastePlaceholder: 'Paste a JWT (eyJhbGciOiJFUzI1NiIs...)',
    pasteSample: SAMPLE_JWT,
    pasteSampleLabel: 'Load sample ES256 JWT',
    cliExample: 'npx quantafeed-pqc-scan scan ./src',
    whatItChecks: [
      '100% client-side decoding — tokens never leave your browser.',
      'Flags quantum-vulnerable asymmetric signers (ES256, EdDSA, RS256) and alg:none.',
      'Maps interim CNSA 1.0 stopgaps (ES384 / PS384) and future ML-DSA rotation.',
      'Automatic Private Key Shield blocks private key uploads.',
    ],
    faqs: [
      {
        q: 'Are pasted JWTs sent to QuantaFeed servers?',
        a: 'No. The Crypto Paste Inspector runs 100% locally inside your browser using pure TypeScript parsers.',
      },
      {
        q: 'Why is ES256 flagged under NSA PP-26-4956?',
        a: 'ES256 uses 256-bit ECDSA (P-256). A quantum attacker who recovers a signing key can forge user login sessions.',
      },
    ],
    relatedFixSlugs: ['jwt-es256-rs256-quantum-migration'],
  },
  {
    slug: 'pem-decoder',
    path: '/tools/pem-decoder',
    name: 'X.509 PEM & Public Key Decoder',
    shortName: 'PEM Decoder',
    title: 'Free Online X.509 Certificate & PEM Public Key Decoder (100% Local) — QuantaFeed',
    description:
      'Decode X.509 PEM certificates and SPKI public keys locally in your browser with pure TypeScript ASN.1 DER parsing.',
    h1: '100% Local X.509 Certificate & PEM Public Key Decoder',
    lead: 'Paste any -----BEGIN CERTIFICATE----- or -----BEGIN PUBLIC KEY----- block to decode RSA modulus bit length, ECC curve, and PQC verdict offline.',
    mode: 'paste',
    pastePlaceholder: 'Paste -----BEGIN CERTIFICATE----- or -----BEGIN PUBLIC KEY-----',
    pasteSample: SAMPLE_PEM,
    pasteSampleLabel: 'Load sample P-256 SPKI PEM',
    cliExample: 'npx quantafeed-pqc-scan scan ./certs',
    whatItChecks: [
      'Pure TypeScript ASN.1 DER parser decodes X.509 certificates and SPKI public keys locally.',
      'Measures exact RSA modulus bit size (1024, 2048, 3072, 4096) and ECC curves.',
      'Private Key Shield immediately refuses private key PEM blocks locally.',
    ],
    faqs: [
      {
        q: 'What happens if I accidentally paste a private key PEM?',
        a: 'QuantaFeed immediately triggers its client-side Private Key Shield and refuses to process or transmit it.',
      },
    ],
    relatedFixSlugs: ['enable-x25519mlkem768-nginx', 'aws-alb-cloudfront-post-quantum-tls'],
  },
  {
    slug: 'ssh-checker',
    path: '/tools/ssh-checker',
    name: 'SSH Post-Quantum KEX & Key Checker',
    shortName: 'SSH Checker',
    title: 'Free SSH Post-Quantum (mlkem768x25519) & ~/.ssh Key Auditor — QuantaFeed',
    description:
      'Audit SSH servers for OpenSSH 10+ mlkem768x25519-sha256 post-quantum key exchange, inspect ~/.ssh public keys locally, or audit GitHub @usernames.',
    h1: 'SSH Post-Quantum Key Exchange (mlkem768x25519) & Key Auditor',
    lead: 'Paste an OpenSSH public key locally, audit any GitHub @username’s public SSH keys, or probe live port-22 KEXINIT via CLI.',
    mode: 'ssh',
    pastePlaceholder: 'Paste ssh-ed25519 / ssh-rsa / ecdsa-sha2-* public key line…',
    pasteSample: SAMPLE_SSH_PUB,
    pasteSampleLabel: 'Load sample ssh-ed25519 key',
    cliExample: 'npx quantafeed-pqc-scan ssh github.com',
    whatItChecks: [
      'Raw TCP RFC 4253 SSH_MSG_KEXINIT probe via CLI checks mlkem768x25519-sha256 and sntrup761x25519-sha512.',
      'Audits any GitHub @username’s published SSH keys (`github.com/<user>.keys`).',
      'Local paste inspector grades exact RSA bit lengths, Ed25519, ECDSA, and ssh-mldsa* keys.',
    ],
    faqs: [
      {
        q: 'How do I fix the OpenSSH 10.1 post-quantum warning?',
        a: 'Upgrade sshd to OpenSSH 9.9+ (10.0+ recommended) and put mlkem768x25519-sha256 first in KexAlgorithms.',
      },
    ],
    relatedFixSlugs: ['openssh-post-quantum-kex-warning'],
  },
  {
    slug: 'subdomain-finder',
    path: '/tools/subdomain-finder',
    name: 'CT Subdomain & CDN Illusion Scanner',
    shortName: 'Subdomains / CT',
    title: 'Free Certificate Transparency Subdomain & Shadow API TLS Scanner — QuantaFeed',
    description:
      'Discover hidden subdomains via Certificate Transparency logs and live-probe api.*, auth.*, vpn.*, and mail.* for TLS 1.3 post-quantum readiness.',
    h1: 'Certificate Transparency Subdomain & CDN Illusion Scanner',
    lead: 'Expose The CDN Illusion: discover operational subdomains via crt.sh and probe api.*, auth.*, login.*, vpn.*, and mail.* side-by-side against your homepage.',
    mode: 'domain',
    targetScanTab: 'tls',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'Parallel probes of high-value operational prefixes (api, auth, sso, login, vpn, mail, admin).',
      'Certificate Transparency log discovery (crt.sh with Cert Spotter fallback).',
      'Quantifies exact apex vs. operational surface exposure gap.',
    ],
    faqs: [
      {
        q: 'What is The CDN Illusion?',
        a: 'Your homepage behind Cloudflare or Fastly passes PQC checks with X25519MLKEM768 while real operational subdomains stay exposed on classical 256-bit ECC.',
      },
    ],
    relatedFixSlugs: [
      'cloudflare-origin-post-quantum-tls',
      'aws-alb-cloudfront-post-quantum-tls',
      'enable-x25519mlkem768-nginx',
    ],
  },
  {
    slug: 'mta-sts-checker',
    path: '/tools/mta-sts-checker',
    name: 'MTA-STS, DANE & Email TLS Checker + Generator',
    shortName: 'MTA-STS & Email',
    title: 'Free MTA-STS, DANE & Email TLS Checker + Policy Generator — QuantaFeed',
    description:
      'Check your domain’s _mta-sts record, HTTPS policy file, DANE/TLSA, and generate a ready-to-deploy mta-sts.txt policy in one click.',
    h1: 'Free MTA-STS, DANE & Email TLS Checker + Policy Generator',
    lead: 'Scan any domain’s live MTA-STS, DANE/TLSA, SPF, DMARC, and DKIM setup — or generate a compliant mta-sts.txt policy and DNS TXT record below.',
    mode: 'mta_sts',
    targetScanTab: 'email',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'DNS-over-HTTPS _mta-sts TXT lookup and live HTTPS fetch of /.well-known/mta-sts.txt.',
      'Validates enforce vs. testing mode, max_age, and MX alignment.',
      'Inspects DANE/TLSA records alongside SPF, DMARC, and opportunistic MX STARTTLS.',
    ],
    faqs: [
      {
        q: 'Why does MTA-STS matter for post-quantum security?',
        a: 'Without MTA-STS or DANE, an attacker can strip STARTTLS on SMTP connections and force plaintext mail delivery.',
      },
    ],
    relatedFixSlugs: ['mta-sts-missing-policy', 'dkim-1024-bit-rsa-upgrade'],
  },
  {
    slug: 'dnssec-checker',
    path: '/tools/dnssec-checker',
    name: 'DNSSEC Algorithm & Quantum Auditor',
    shortName: 'DNSSEC Checker',
    title: 'Free DNSSEC Checker & DNSKEY Quantum Algorithm Auditor — QuantaFeed',
    description:
      'Inspect any domain’s DNSSEC AD validation flag and DNSKEY signing algorithms against NSA PP-26-4956.',
    h1: 'Free DNSSEC Validation & DNSKEY Algorithm Checker',
    lead: 'Verify DNSSEC Authenticated Data (AD) status via DNS-over-HTTPS and inspect DNSKEY algorithm IDs (Alg 13 P-256, Alg 14 P-384, Alg 15 Ed25519, RSA).',
    mode: 'domain',
    targetScanTab: 'email',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'DNS-over-HTTPS DNSKEY and AD flag validation.',
      'Decodes IANA DNSSEC algorithm IDs and flags 256-bit ECC rollover items.',
      'Combined with MTA-STS, DANE, and DKIM in one scan.',
    ],
    faqs: [
      {
        q: 'Is DNSSEC Algorithm 13 (ECDSA P-256) quantum-safe?',
        a: 'No — Algorithm 13 uses 256-bit ECC. Algorithm 14 (ECDSAP384SHA384) is the CNSA 1.0 interim step while IETF post-quantum DNSSEC matures.',
      },
    ],
    relatedFixSlugs: ['dnssec-algorithm-13-pqc'],
  },
  {
    slug: 'dkim-checker',
    path: '/tools/dkim-checker',
    name: 'DKIM Key Size & Algorithm Checker',
    shortName: 'DKIM Checker',
    title: 'Free DKIM Public Key Size & Quantum Risk Checker — QuantaFeed',
    description:
      'Decode DKIM TXT records (p= SPKI keys) across common selectors to check RSA-1024, RSA-2048, RSA-3072+, and Ed25519 key strength.',
    h1: 'Free DKIM Public Key Size & Algorithm Checker',
    lead: 'Probe common DKIM selectors via DNS-over-HTTPS, parse the ASN.1 SPKI key in p=, and immediately flag weak 1024-bit RSA selectors.',
    mode: 'domain',
    targetScanTab: 'email',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'Probes common selectors (google, selector1, selector2, s1, s2, k1, default, mail, dkim).',
      'Decodes exact RSA modulus bit length and RFC 8463 Ed25519 keys.',
      'Highlights weak 1024-bit RSA keys needing immediate rotation.',
    ],
    faqs: [
      {
        q: 'Why is 1024-bit RSA DKIM flagged as critical?',
        a: '1024-bit RSA is weak even against classical attacks and fails modern security and NSA PP-26-4956 baselines.',
      },
    ],
    relatedFixSlugs: ['dkim-1024-bit-rsa-upgrade'],
  },
  {
    slug: 'jwks-checker',
    path: '/tools/jwks-checker',
    name: 'OIDC / OAuth JWKS Quantum Checker',
    shortName: 'OIDC / JWKS',
    title: 'Free OIDC / OAuth JWKS Endpoint & Login Token Quantum Checker — QuantaFeed',
    description:
      'Discover /.well-known/openid-configuration and OAuth JWKS endpoints across your domain and auth subdomains to grade signing keys and catch leaked secrets.',
    h1: 'Free OIDC / OAuth JWKS & Login Token Quantum Checker',
    lead: 'Auto-discover OpenID Connect & RFC 8414 OAuth metadata across apex and login/auth/sso subdomains, grade every published JWK key, and flag any leaked private parameters.',
    mode: 'domain',
    targetScanTab: 'login',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'Probes /.well-known/openid-configuration and /.well-known/oauth-authorization-server across apex + 7 auth subdomains.',
      'Grades every published key in jwks_uri (RSA bits, P-256/P-384, Ed25519, ML-DSA).',
      'Critically flags any JWKS publishing private (`d`) or symmetric (`k`) key parameters.',
    ],
    faqs: [
      {
        q: 'Why audit JWKS if TLS 1.3 ML-KEM is already enabled?',
        a: 'TLS protects transport, while JWKS keys sign user login tokens. Compromising an ES256 or RSA-2048 signing key lets an attacker forge arbitrary logins.',
      },
    ],
    relatedFixSlugs: ['jwt-es256-rs256-quantum-migration'],
  },
  {
    slug: 'cbom-generator',
    path: '/tools/cbom-generator',
    name: 'Open-Source CycloneDX 1.6 CBOM Generator',
    shortName: 'CBOM Generator',
    title: 'Free Open-Source CycloneDX 1.6 CBOM Generator (CLI & Web) — QuantaFeed',
    description:
      'Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for domains, servers, SSH keys, and source code with npx quantafeed-pqc-scan --cbom.',
    h1: 'Free Open-Source CycloneDX 1.6 CBOM Generator',
    lead: 'Build an interactive CLI command to generate a CycloneDX 1.6 CBOM JSON inventory and wire CI/CD post-quantum gates — zero signup, MIT open source.',
    mode: 'cbom',
    cliExample: 'npx quantafeed-pqc-scan --ci --fail-on exposed --cbom --out cbom.json',
    whatItChecks: [
      'Outputs valid CycloneDX 1.6 cryptographic-asset components with algorithms, key sizes, and verdicts.',
      'Covers live domains/TLS/DNSSEC/JWKS plus local Nginx, Caddy, Terraform, Kubernetes, WireGuard, and ~/.ssh.',
      'CI/CD pipeline gate (`--ci --fail-on exposed`) exits with code 2 on threshold breach.',
    ],
    faqs: [
      {
        q: 'Is QuantaFeed CBOM output compatible with CycloneDX 1.6 tooling?',
        a: 'Yes — it emits standard CycloneDX 1.6 JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`) with cryptographic asset metadata.',
      },
    ],
    relatedFixSlugs: [
      'enable-x25519mlkem768-nginx',
      'openssh-post-quantum-kex-warning',
      'jwt-es256-rs256-quantum-migration',
    ],
  },
  {
    slug: 'wireguard-checker',
    path: '/tools/wireguard-checker',
    name: 'WireGuard Quantum PresharedKey Checker',
    shortName: 'WireGuard',
    title: 'Free Local WireGuard wg0.conf Quantum PresharedKey Auditor — QuantaFeed',
    description:
      'Audit WireGuard configs 100% locally in your browser or CLI to check for 256-bit PresharedKey post-quantum HNDL defense.',
    h1: '100% Local WireGuard Post-Quantum PresharedKey Checker',
    lead: 'Paste a redacted WireGuard config below (100% client-side, Private Key Shield active) to verify every [Peer] stanza has a 256-bit PresharedKey.',
    mode: 'paste',
    pastePlaceholder: 'Paste your WireGuard [Peer] config (PrivateKey never needed)…',
    pasteSample: SAMPLE_WIREGUARD,
    pasteSampleLabel: 'Load sample wg0.conf',
    cliExample: 'npx quantafeed-pqc-scan scan /etc/wireguard',
    whatItChecks: [
      'Parses WireGuard INI configs 100% client-side in your browser.',
      'Flags [Peer] stanzas missing PresharedKey.',
      'Automatic Private Key Shield refuses to upload any PrivateKey lines.',
    ],
    faqs: [
      {
        q: 'Does PresharedKey protect WireGuard against quantum computers?',
        a: 'Yes — mixing a 256-bit symmetric PresharedKey (`wg genpsk`) into WireGuard’s handshake defends against Harvest-Now-Decrypt-Later attacks on Curve25519.',
      },
    ],
    relatedFixSlugs: ['wireguard-presharedkey-quantum-protection'],
  },
];

export const WEB_FIX_PAGES: readonly WebFixPage[] = [
  {
    slug: 'enable-x25519mlkem768-nginx',
    path: '/fix/enable-x25519mlkem768-nginx',
    stack: 'Nginx + OpenSSL 3.5',
    title: 'How to Enable X25519MLKEM768 Post-Quantum TLS 1.3 in Nginx — QuantaFeed',
    description:
      'Enable RFC 10024 hybrid post-quantum TLS 1.3 (X25519MLKEM768) in Nginx with OpenSSL 3.5+ and verify live.',
    h1: 'Enable X25519MLKEM768 Post-Quantum TLS in Nginx',
    summary:
      'Upgrade Nginx to a build linked against OpenSSL 3.5+ (Nginx >= 1.27.3), enable TLSv1.3, and prepend X25519MLKEM768 to ssl_ecdh_curve with zero downtime.',
    symptom: 'Nginx negotiates classical X25519 or secp256r1 (flagged PP_26_4956_EXPOSED) instead of X25519MLKEM768.',
    configSnippet: `# /etc/nginx/conf.d/ssl-pqc.conf (requires Nginx linked with OpenSSL >= 3.5)
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1;
ssl_prefer_server_ciphers off;

# Verify OpenSSL linkage before reloading:
# nginx -V 2>&1 | grep -i openssl
# nginx -t && systemctl reload nginx`,
    verifyCmd:
      'openssl s_client -connect yourdomain.com:443 -servername yourdomain.com -tls1_3 -groups X25519MLKEM768 </dev/null | grep -i "Server Temp Key"',
    faqs: [
      {
        q: 'Why does Nginx still negotiate X25519 after upgrading OpenSSL to 3.5?',
        a: 'Usually an older config file pins `ssl_ecdh_curve X25519:prime256v1;` which overrides OpenSSL 3.5 defaults.',
      },
    ],
    relatedToolSlug: 'ssl-tls-checker',
  },
  {
    slug: 'cloudflare-origin-post-quantum-tls',
    path: '/fix/cloudflare-origin-post-quantum-tls',
    stack: 'Cloudflare Edge + Origin',
    title: 'Fix The CDN Illusion: Enable Post-Quantum TLS on Cloudflare Origins — QuantaFeed',
    description:
      'Enable Cloudflare Origin Post-Quantum TLS and upgrade DNS-only subdomains to eliminate The CDN Illusion.',
    h1: 'Fix The CDN Illusion: Cloudflare Edge-to-Origin PQC TLS',
    summary:
      'Proxy exposed operational subdomains or upgrade origin TLS stacks to OpenSSL 3.5+ and enable Cloudflare Automatic Origin Post-Quantum Encryption.',
    symptom: 'Apex passes with X25519MLKEM768 behind Cloudflare while api.*, auth.*, or origin servers stay on classical X25519/P-256.',
    configSnippet: `# 1. Enable Cloudflare Origin PQC via API (Zero-Downtime):
curl -X PATCH "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/settings/origin_pq" \\
  -H "Authorization: Bearer $CF_API_TOKEN" \\
  -H "Content-Type: application/json" \\
  --data '{"value":"on"}'

# 2. Enforce TLS 1.3 minimum on modern zones:
# SSL/TLS -> Edge Certificates -> Minimum TLS Version -> TLS 1.3`,
    verifyCmd: 'npx quantafeed-pqc-scan domain yourdomain.com',
    faqs: [
      {
        q: 'Does Cloudflare proxy alone protect my origin hop?',
        a: 'Only when both Cloudflare-to-Origin PQC is enabled AND your origin server supports TLS 1.3 ML-KEM.',
      },
    ],
    relatedToolSlug: 'subdomain-finder',
  },
  {
    slug: 'aws-alb-cloudfront-post-quantum-tls',
    path: '/fix/aws-alb-cloudfront-post-quantum-tls',
    stack: 'AWS ALB / CloudFront',
    title: 'Enable Post-Quantum TLS (ML-KEM) on AWS ALB & CloudFront — QuantaFeed',
    description:
      'Update AWS ALB and CloudFront TLS policies in Terraform to negotiate hybrid X25519MLKEM768.',
    h1: 'Enable Post-Quantum TLS on AWS ALB & CloudFront (Terraform)',
    summary:
      'Switch legacy ELBSecurityPolicy-2016-08 / TLS13-1-2 policies to AWS post-quantum TLS 1.3 policies.',
    symptom: 'AWS ALB or CloudFront endpoints negotiate classical X25519 or allow TLS 1.2 downgrades.',
    configSnippet: `# Terraform: AWS Application Load Balancer HTTPS Listener with PQC Policy
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.main.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}`,
    verifyCmd:
      'openssl s_client -connect api.yourdomain.com:443 -servername api.yourdomain.com -tls1_3 -groups X25519MLKEM768 </dev/null',
    faqs: [
      {
        q: 'Does the AWS ALB PQ policy break older browsers?',
        a: 'No. Hybrid ML-KEM negotiates X25519MLKEM768 with modern clients and falls back cleanly for older TLS 1.3 clients.',
      },
    ],
    relatedToolSlug: 'ssl-tls-checker',
  },
  {
    slug: 'enable-post-quantum-tls-caddy',
    path: '/fix/enable-post-quantum-tls-caddy',
    stack: 'Caddy >= 2.10 (Go 1.24+)',
    title: 'Enable Post-Quantum TLS (X25519MLKEM768) in Caddy — QuantaFeed',
    description:
      'Caddy 2.10+ built with Go 1.24+ enables X25519MLKEM768 automatically once classical curve pins are removed.',
    h1: 'Enable Post-Quantum TLS 1.3 in Caddy (Go 1.24+)',
    summary:
      'Upgrade to Caddy 2.10+ compiled with Go 1.24+ and remove any pinned classical curves block.',
    symptom: 'Older Caddy builds or pinned curves directives force classical X25519/P-256 key exchange.',
    configSnippet: `# Caddyfile (Caddy >= 2.10 built with Go >= 1.24)
yourdomain.com {
  tls {
    protocols tls1.3
    # Remove any classical-only 'curves x25519 secp256r1' line!
  }
  reverse_proxy 127.0.0.1:8080
}`,
    verifyCmd:
      'caddy version && openssl s_client -connect yourdomain.com:443 -servername yourdomain.com -tls1_3 -groups X25519MLKEM768 </dev/null',
    faqs: [
      {
        q: 'Does Caddy enable X25519MLKEM768 by default?',
        a: 'Yes, when built with Go 1.24+ and without a classical-only curves pin.',
      },
    ],
    relatedToolSlug: 'ssl-tls-checker',
  },
  {
    slug: 'enable-post-quantum-tls-envoy',
    path: '/fix/enable-post-quantum-tls-envoy',
    stack: 'Envoy >= 1.33 (BoringSSL)',
    title: 'Enable X25519MLKEM768 Post-Quantum TLS in Envoy Proxy — QuantaFeed',
    description:
      'Configure Envoy Proxy 1.33+ ecdh_curves to enable BoringSSL hybrid X25519MLKEM768 key exchange.',
    h1: 'Enable X25519MLKEM768 Post-Quantum TLS in Envoy Proxy',
    summary:
      'Upgrade Envoy to 1.33+ and prioritize X25519MLKEM768 in DownstreamTlsContext ecdh_curves.',
    symptom: 'Envoy ingress gateways negotiate classical X25519 due to older BoringSSL or pinned ecdh_curves.',
    configSnippet: `# envoy.yaml (Envoy >= 1.33)
common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_3
    ecdh_curves:
      - X25519MLKEM768
      - X25519
      - P-384`,
    verifyCmd:
      'openssl s_client -connect api.yourdomain.com:443 -servername api.yourdomain.com -tls1_3 -groups X25519MLKEM768 </dev/null',
    faqs: [
      {
        q: 'Does Istio inherit this Envoy setting?',
        a: 'Yes — once Envoy is 1.33+, setting ecdhCurves with X25519MLKEM768 enables hybrid ML-KEM.',
      },
    ],
    relatedToolSlug: 'ssl-tls-checker',
  },
  {
    slug: 'enable-post-quantum-tls-haproxy',
    path: '/fix/enable-post-quantum-tls-haproxy',
    stack: 'HAProxy + OpenSSL 3.5',
    title: 'Enable X25519MLKEM768 Post-Quantum TLS in HAProxy — QuantaFeed',
    description:
      'Configure HAProxy linked against OpenSSL 3.5+ with ssl-default-bind-curves X25519MLKEM768.',
    h1: 'Enable X25519MLKEM768 Post-Quantum TLS in HAProxy',
    summary: 'Link HAProxy against OpenSSL 3.5+ and set ssl-default-bind-curves to include X25519MLKEM768.',
    symptom: 'HAProxy negotiates classical ECDHE curves instead of hybrid ML-KEM.',
    configSnippet: `# /etc/haproxy/haproxy.cfg (requires OpenSSL >= 3.5)
global
  ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets
  ssl-default-bind-curves X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1`,
    verifyCmd:
      'haproxy -vv | grep -i openssl && openssl s_client -connect yourdomain.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null',
    faqs: [
      {
        q: 'How do I check which OpenSSL version HAProxy uses?',
        a: 'Run `haproxy -vv | grep -i openssl` and verify OpenSSL 3.5.0+.',
      },
    ],
    relatedToolSlug: 'ssl-tls-checker',
  },
  {
    slug: 'go-1-24-x25519mlkem768-tls',
    path: '/fix/go-1-24-x25519mlkem768-tls',
    stack: 'Go >= 1.24 crypto/tls',
    title: 'Enable X25519MLKEM768 Post-Quantum TLS in Go 1.24+ — QuantaFeed',
    description:
      'Fix hardcoded CurvePreferences in Go crypto/tls so Go 1.24+ servers negotiate tls.X25519MLKEM768.',
    h1: 'Enable X25519MLKEM768 Post-Quantum TLS in Go 1.24+',
    summary:
      'Upgrade to Go 1.24+ and place tls.X25519MLKEM768 first in tls.Config.CurvePreferences (or leave nil).',
    symptom: 'Go services on <= 1.23 or with hardcoded classical CurvePreferences cannot negotiate ML-KEM.',
    configSnippet: `// Go >= 1.24 crypto/tls server configuration
tlsCfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{
        tls.X25519MLKEM768,
        tls.X25519,
        tls.CurveP384,
    },
}`,
    verifyCmd: 'go version && npx quantafeed-pqc-scan scan .',
    faqs: [
      {
        q: 'Does Go 1.24 enable X25519MLKEM768 automatically?',
        a: 'Yes — unless CurvePreferences is explicitly pinned to classical curves only.',
      },
    ],
    relatedToolSlug: 'cbom-generator',
  },
  {
    slug: 'tls-1-2-downgrade-exposure',
    path: '/fix/tls-1-2-downgrade-exposure',
    stack: 'TLS Protocol Hardening',
    title: 'Fix TLS 1.2 Downgrade Exposure on Post-Quantum Endpoints — QuantaFeed',
    description:
      'RFC 10024 hybrid ML-KEM requires TLS 1.3. Disable TLS 1.2 on modern API and auth endpoints.',
    h1: 'Eliminate TLS 1.2 Classical Downgrade Exposure',
    summary:
      'Disable TLS 1.0/1.1 immediately and enforce TLS 1.3-only on API, auth, and internal endpoints.',
    symptom: 'Server supports X25519MLKEM768 on TLS 1.3 but still allows classical TLS 1.2 downgrade handshakes.',
    configSnippet: `# Nginx: enforce TLS 1.3 on API / auth endpoints
ssl_protocols TLSv1.3;`,
    verifyCmd: 'openssl s_client -connect api.yourdomain.com:443 -tls1_2 </dev/null',
    faqs: [
      {
        q: 'Can TLS 1.2 negotiate ML-KEM?',
        a: 'No — RFC 10024 hybrid ML-KEM is TLS 1.3 only.',
      },
    ],
    relatedToolSlug: 'ssl-tls-checker',
  },
  {
    slug: 'openssh-post-quantum-kex-warning',
    path: '/fix/openssh-post-quantum-kex-warning',
    stack: 'OpenSSH >= 9.9 / 10.x',
    title: 'Fix OpenSSH "connection is not using a post-quantum key exchange" Warning — QuantaFeed',
    description:
      'Enable mlkem768x25519-sha256 in sshd_config to resolve the OpenSSH 10.1 post-quantum warning.',
    h1: 'Fix OpenSSH Post-Quantum Key Exchange Warning (mlkem768x25519-sha256)',
    summary:
      'Upgrade sshd to OpenSSH 9.9+ (10.0+ recommended) and place mlkem768x25519-sha256 first in KexAlgorithms.',
    symptom: 'OpenSSH 10.1+ prints: "WARNING: connection is not using a post-quantum key exchange algorithm."',
    configSnippet: `# /etc/ssh/sshd_config (OpenSSH >= 9.9, 10.0+ recommended)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256

sudo sshd -t && sudo systemctl reload ssh`,
    verifyCmd: 'npx quantafeed-pqc-scan ssh bastion.yourdomain.com',
    faqs: [
      {
        q: 'Will this break older SSH clients?',
        a: 'No — keeping curve25519-sha256 at the end allows legacy clients while upgrading modern clients automatically.',
      },
    ],
    relatedToolSlug: 'ssh-checker',
  },
  {
    slug: 'wireguard-presharedkey-quantum-protection',
    path: '/fix/wireguard-presharedkey-quantum-protection',
    stack: 'WireGuard VPN',
    title: 'Add Post-Quantum PresharedKey Protection to WireGuard Tunnels — QuantaFeed',
    description:
      'Add a 256-bit symmetric PresharedKey to every WireGuard [Peer] block for post-quantum HNDL defense.',
    h1: 'Add Post-Quantum PresharedKey to WireGuard Tunnels',
    summary:
      'Generate a unique 256-bit key with `wg genpsk` and add `PresharedKey` on both sides of each peer.',
    symptom: 'WireGuard [Peer] stanzas omit PresharedKey, relying solely on classical Curve25519.',
    configSnippet: `wg genpsk > peer1.psk

[Peer]
PublicKey = <PEER_PUBLIC_KEY>
PresharedKey = <OUTPUT_OF_WG_GENPSK>
AllowedIPs = 10.10.0.2/32`,
    verifyCmd: 'npx quantafeed-pqc-scan scan /etc/wireguard',
    faqs: [
      {
        q: 'Should each WireGuard peer have a unique PresharedKey?',
        a: 'Yes — generate a separate key per peer pair with `wg genpsk`.',
      },
    ],
    relatedToolSlug: 'wireguard-checker',
  },
  {
    slug: 'jwt-es256-rs256-quantum-migration',
    path: '/fix/jwt-es256-rs256-quantum-migration',
    stack: 'OIDC / OAuth / JWT',
    title: 'Migrate JWT & OIDC Login Signers (ES256 / RS256) for Post-Quantum Readiness — QuantaFeed',
    description:
      'Harden OIDC/OAuth JWKS login signers with short TTLs, multi-kid rotation, ES384/PS384 stopgaps, and ML-DSA prep.',
    h1: 'Harden & Migrate JWT / OIDC Signers (ES256 / RS256)',
    summary:
      'Shorten JWT TTLs, rotate off 256-bit ECC / RSA-2048 toward CNSA 1.0 interim (ES384 / PS384 / RSA-3072+), and prepare multi-kid JWKS rotation for ML-DSA.',
    symptom: 'OIDC JWKS publishes ES256 (P-256), Ed25519, or RSA-2048 keys flagged by NSA PP-26-4956.',
    configSnippet: `const jwtSignOptions = {
  algorithm: 'ES384', // CNSA 1.0 interim stopgap until JOSE ML-DSA rollout
  expiresIn: '15m',
  keyid: 'auth-2026-q4-p384',
};`,
    verifyCmd: 'npx quantafeed-pqc-scan domain yourdomain.com',
    faqs: [
      {
        q: 'Can I switch JWT signing to ML-DSA today?',
        a: 'While IdPs roll out ML-DSA JOSE support, use short token TTLs, automated multi-kid JWKS rotation, and move from ES256/RSA-2048 to ES384 or RSA-3072+.',
      },
    ],
    relatedToolSlug: 'jwks-checker',
  },
  {
    slug: 'mta-sts-missing-policy',
    path: '/fix/mta-sts-missing-policy',
    stack: 'Email Transport (MTA-STS)',
    title: 'Fix Missing or Testing MTA-STS Policy — QuantaFeed',
    description:
      'Deploy /.well-known/mta-sts.txt and _mta-sts DNS TXT records to enforce encrypted SMTP delivery.',
    h1: 'Fix Missing MTA-STS Policy & Enforce Encrypted Email Delivery',
    summary:
      'Publish https://mta-sts.yourdomain.com/.well-known/mta-sts.txt along with _mta-sts and _smtp._tls DNS TXT records.',
    symptom: 'Domain lacks an enforced MTA-STS policy, leaving inbound SMTP vulnerable to STARTTLS stripping.',
    configSnippet: `# https://mta-sts.yourdomain.com/.well-known/mta-sts.txt
version: STSv1
mode: enforce
mx: *.mail.protection.outlook.com
mx: aspmx.l.google.com
max_age: 604800

# DNS TXT records:
_mta-sts.yourdomain.com.  300 IN TXT "v=STSv1; id=20261204T010000"
_smtp._tls.yourdomain.com. 300 IN TXT "v=TLSRPTv1; rua=mailto:tls-reports@yourdomain.com"`,
    verifyCmd: 'curl -sS https://mta-sts.yourdomain.com/.well-known/mta-sts.txt',
    faqs: [
      {
        q: 'Should I roll out with testing mode first?',
        a: 'Yes — run `mode: testing` with TLS-RPT for 7–14 days, confirm zero MX errors, then switch to `mode: enforce`.',
      },
    ],
    relatedToolSlug: 'mta-sts-checker',
  },
  {
    slug: 'dkim-1024-bit-rsa-upgrade',
    path: '/fix/dkim-1024-bit-rsa-upgrade',
    stack: 'Email Signing (DKIM)',
    title: 'Upgrade Weak 1024-Bit RSA DKIM Keys — QuantaFeed',
    description:
      'Rotate legacy 1024-bit RSA DKIM selectors to 2048-bit or 3072-bit keys without breaking mail delivery.',
    h1: 'Upgrade Legacy 1024-Bit RSA DKIM Keys',
    summary:
      'Publish a 2048-bit or 3072-bit RSA key on a new DKIM selector, cut over signing, and retire the 1024-bit selector after 7 days.',
    symptom: 'DKIM TXT record p= decodes to 1024-bit RSA.',
    configSnippet: `openssl genrsa -out dkim-2026.private.pem 3072
openssl rsa -in dkim-2026.private.pem -pubout -out dkim-2026.public.pem
# Publish under a fresh selector: s2026._domainkey.yourdomain.com`,
    verifyCmd: 'dig +short TXT selector1._domainkey.yourdomain.com',
    faqs: [
      {
        q: 'Do 2048-bit or 3072-bit DKIM keys fit in DNS TXT records?',
        a: 'Yes — DNS splits strings into 255-character chunks automatically.',
      },
    ],
    relatedToolSlug: 'dkim-checker',
  },
  {
    slug: 'dnssec-algorithm-13-pqc',
    path: '/fix/dnssec-algorithm-13-pqc',
    stack: 'DNSSEC Zone Signing',
    title: 'Enable DNSSEC & Plan Post-Quantum DNSKEY Transition — QuantaFeed',
    description:
      'Enable DNSSEC and evaluate Algorithm 13/15 vs Algorithm 14 (P-384) interim hardening.',
    h1: 'Enable DNSSEC & Plan Post-Quantum DNSKEY Transition',
    summary:
      'Enable DNSSEC at your authoritative DNS host and publish the DS record at your registrar.',
    symptom: 'Zone has DNSSEC disabled or uses 256-bit ECC (Alg 13/15) without a rollover plan.',
    configSnippet: `dig +dnssec +multi yourdomain.com DNSKEY
dig +dnssec yourdomain.com A | grep -E "flags:|RRSIG"`,
    verifyCmd: 'dig +dnssec yourdomain.com DNSKEY',
    faqs: [
      {
        q: 'Why does DNSSEC matter for PQC readiness?',
        a: 'DNSSEC prevents spoofed DNS replies from stripping MTA-STS, DANE, or DKIM records.',
      },
    ],
    relatedToolSlug: 'dnssec-checker',
  },
];

export const WEB_TOOL_PAGES_BY_SLUG = new Map<string, WebToolPage>(
  WEB_TOOL_PAGES.map((t) => [t.slug, t]),
);

export const WEB_FIX_PAGES_BY_SLUG = new Map<string, WebFixPage>(
  WEB_FIX_PAGES.map((f) => [f.slug, f]),
);

/**
 * Maps any FixChecklistItem (from FixPlanView) to its dedicated `/fix/:slug` guide URL
 * (GTmetrix / Snyk pattern: every failing check links directly to a permanent fix guide).
 */
export function matchFixSlugForFinding(text: string): string {
  const low = text.toLowerCase();
  if (low.includes('mta-sts')) return 'mta-sts-missing-policy';
  if (low.includes('dkim')) return 'dkim-1024-bit-rsa-upgrade';
  if (low.includes('dnssec')) return 'dnssec-algorithm-13-pqc';
  if (low.includes('ssh') || low.includes('mlkem768x25519') || low.includes('openssh')) {
    return 'openssh-post-quantum-kex-warning';
  }
  if (low.includes('wireguard') || low.includes('presharedkey')) {
    return 'wireguard-presharedkey-quantum-protection';
  }
  if (low.includes('jwt') || low.includes('jwks') || low.includes('oidc') || low.includes('login')) {
    return 'jwt-es256-rs256-quantum-migration';
  }
  if (low.includes('tls 1.2') || low.includes('downgrade')) {
    return 'tls-1-2-downgrade-exposure';
  }
  if (low.includes('cloudflare')) return 'cloudflare-origin-post-quantum-tls';
  if (low.includes('aws') || low.includes('alb') || low.includes('cloudfront') || low.includes('terraform')) {
    return 'aws-alb-cloudfront-post-quantum-tls';
  }
  if (low.includes('caddy')) return 'enable-post-quantum-tls-caddy';
  if (low.includes('envoy')) return 'enable-post-quantum-tls-envoy';
  if (low.includes('haproxy')) return 'enable-post-quantum-tls-haproxy';
  if (low.includes('go ')) return 'go-1-24-x25519mlkem768-tls';
  return 'enable-x25519mlkem768-nginx';
}
