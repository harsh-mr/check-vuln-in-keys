/**
 * Server-side SEO, AEO & JSON-LD catalog for QuantaFeed's unbundled micro-tools,
 * per-rule `/fix/*` remediation guides, comparison matrices, and live CDN Illusion report.
 *
 * Inspired by high-traffic global security/utility leaders (SSL Labs, MXToolbox,
 * GTmetrix, Snyk, JWT.io, SecurityHeaders, EasyDMARC): every capability and failing
 * audit rule gets its own clean, crawlable path URL with rich HTML, FAQs, and JSON-LD.
 */

export interface FaqItem {
  q: string;
  a: string;
}

export interface ToolPageSpec {
  slug: string;
  path: string;
  name: string;
  title: string;
  description: string;
  h1: string;
  lead: string;
  cliExample: string;
  whatItChecks: string[];
  faqs: FaqItem[];
  relatedFixSlugs: string[];
}

export interface FixPageSpec {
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
  faqs: FaqItem[];
  relatedToolSlug: string;
}

export const TOOL_PAGES: readonly ToolPageSpec[] = [
  {
    slug: 'ssl-tls-checker',
    path: '/tools/ssl-tls-checker',
    name: 'SSL / TLS 1.3 & Post-Quantum Checker',
    title: 'Free SSL / TLS 1.3 & Post-Quantum (X25519MLKEM768) Checker — QuantaFeed',
    description:
      'Test any website or API endpoint for TLS 1.3, X25519MLKEM768, ML-KEM-1024, TLS 1.2 downgrade risk, X.509 certificate chains, and NSA PP-26-4956 compliance in seconds. No signup.',
    h1: 'Free SSL / TLS 1.3 & Post-Quantum Key Exchange Checker',
    lead: 'Run a raw-wire TLS 1.3 ClientHello handshake against any public domain to verify X25519MLKEM768 (RFC 10024), MLKEM1024 (CNSA 2.0), X.509 certificate chain key sizes, and hidden subdomain exposure.',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'Raw-wire TLS 1.3 key exchange negotiation (MLKEM1024 0x0202, SecP384r1MLKEM1024 0x11ed, X25519MLKEM768 0x11ec, or classical X25519/P-256).',
      'TLS 1.2 downgrade availability and middlebox/HelloRetryRequest drop detection without false failures.',
      'Full X.509 leaf & intermediate certificate key sizes (RSA-2048 vs RSA-3072+ vs P-256/P-384 vs ML-DSA).',
      'Exact copy-paste openssl s_client reproduction command and zero-downtime server remediation diffs.',
    ],
    faqs: [
      {
        q: 'How is QuantaFeed different from Qualys SSL Labs?',
        a: 'QuantaFeed adds live RFC 10024 ML-KEM post-quantum key exchange probing, Certificate Transparency subdomain discovery (exposing The CDN Illusion), OIDC/JWKS token signing audits, DNSSEC/MTA-STS/DKIM checks, and copy-paste fix diffs in under 30 seconds.',
      },
      {
        q: 'What does X25519MLKEM768 mean in a TLS 1.3 handshake?',
        a: 'X25519MLKEM768 (IANA 0x11ec, IETF RFC 10024) combines classical X25519 with NIST FIPS 203 ML-KEM-768 so encrypted traffic recorded today cannot be decrypted later by a quantum computer.',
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
    title: 'Free Local JWT Decoder & Post-Quantum Algorithm Checker (ES256 / RS256) — QuantaFeed',
    description:
      'Decode and audit JSON Web Tokens (JWT) 100% locally in your browser. Inspect header alg (ES256, EdDSA, RS256), claims, and NSA PP-26-4956 quantum signing exposure with zero server upload.',
    h1: '100% Local JWT Decoder & Quantum-Safety Inspector',
    lead: 'Paste any JWT header/payload directly in your browser to decode claims and check whether its signature algorithm (ES256, EdDSA, RS256, PS384) is flagged under NSA PP-26-4956 — with a built-in Private Key Shield.',
    cliExample: 'npx quantafeed-pqc-scan scan ./src',
    whatItChecks: [
      'Decodes JWT header and payload 100% client-side — tokens never leave your browser.',
      'Flags quantum-vulnerable asymmetric signers (ES256 / P-256, EdDSA / Ed25519, RS256) and weak HMAC choices.',
      'Detects dangerous alg:none headers and maps migration paths to ML-DSA / CNSA 1.0 interim stopgaps.',
      'Automatic Private Key Shield refuses to transmit private key material over any network.',
    ],
    faqs: [
      {
        q: 'Are pasted JWTs sent to QuantaFeed servers?',
        a: 'No. The Crypto Paste Inspector runs 100% locally inside your browser using pure TypeScript parsers. Nothing is uploaded or logged.',
      },
      {
        q: 'Why is ES256 flagged for post-quantum risk?',
        a: 'ES256 uses 256-bit ECDSA (P-256). Under NSA Advisory PP-26-4956, 256-bit ECC signing keys are flagged because a cryptanalytically relevant quantum computer can derive the private signing key and forge user sessions.',
      },
    ],
    relatedFixSlugs: ['jwt-es256-rs256-quantum-migration'],
  },
  {
    slug: 'pem-decoder',
    path: '/tools/pem-decoder',
    name: 'X.509 PEM & Public Key Decoder',
    title: 'Free Online X.509 Certificate & PEM Public Key Decoder (100% Local) — QuantaFeed',
    description:
      'Decode X.509 PEM certificates and SPKI public keys locally in your browser with pure TypeScript ASN.1 DER parsing. Check RSA bit length, ECC curve, and PQC readiness instantly.',
    h1: '100% Local X.509 Certificate & PEM Public Key Decoder',
    lead: 'Paste any -----BEGIN CERTIFICATE----- or -----BEGIN PUBLIC KEY----- PEM block to decode subject, issuer, RSA modulus bit length, ECC curve, and CNSA 2.0 readiness completely offline in your browser.',
    cliExample: 'npx quantafeed-pqc-scan scan ./certs',
    whatItChecks: [
      'Pure-TypeScript ASN.1 DER parser decodes X.509 certificates and SPKI public keys without native binaries.',
      'Measures exact RSA modulus bit length (flags RSA-1024 and legacy RSA-2048 vs RSA-3072/4096).',
      'Identifies elliptic curves (P-256, P-384, P-521, Ed25519) and NIST ML-DSA OIDs.',
      'Blocks private key PEM blocks locally via Private Key Shield so secrets are never exposed.',
    ],
    faqs: [
      {
        q: 'What happens if I accidentally paste a private key PEM?',
        a: 'QuantaFeed immediately triggers its client-side Private Key Shield, halts processing, and never sends anything over the network.',
      },
    ],
    relatedFixSlugs: ['enable-x25519mlkem768-nginx', 'aws-alb-cloudfront-post-quantum-tls'],
  },
  {
    slug: 'ssh-checker',
    path: '/tools/ssh-checker',
    name: 'SSH Post-Quantum KEX & Key Checker',
    title: 'Free SSH Post-Quantum (mlkem768x25519) & ~/.ssh Key Auditor — QuantaFeed',
    description:
      'Audit SSH servers for OpenSSH 10+ mlkem768x25519-sha256 post-quantum key exchange and inspect ~/.ssh public keys or GitHub user keys for RSA/Ed25519 quantum risk.',
    h1: 'SSH Post-Quantum Key Exchange (mlkem768x25519) & Key Auditor',
    lead: 'Check whether your SSH servers negotiate OpenSSH 9.9+/10.x post-quantum hybrid key exchange (mlkem768x25519-sha256 or sntrup761x25519-sha512), inspect ~/.ssh/*.pub locally, or audit any GitHub @username.',
    cliExample: 'npx quantafeed-pqc-scan ssh github.com',
    whatItChecks: [
      'Raw TCP RFC 4253 SSH_MSG_KEXINIT probe detects mlkem768x25519-sha256, sntrup761x25519-sha512, and ssh-mldsa*.',
      'Explains and fixes the OpenSSH 10.1 "WARNING: connection is not using a post-quantum key exchange algorithm" prompt.',
      'Local CLI audits ~/.ssh/*.pub and ~/.ssh/config offline without ever reading private keys.',
      'Browser paste inspector decodes ssh-rsa (exact bit size), ssh-ed25519, ecdsa-sha2-*, and GitHub @user public keys.',
    ],
    faqs: [
      {
        q: 'How do I fix the OpenSSH post-quantum key exchange warning?',
        a: 'Upgrade both client and server to OpenSSH 9.9+ (10.0+ recommended) and ensure KexAlgorithms includes mlkem768x25519-sha256 (or sntrup761x25519-sha512@openssh.com) without an old pinned classical-only list.',
      },
    ],
    relatedFixSlugs: ['openssh-post-quantum-kex-warning'],
  },
  {
    slug: 'subdomain-finder',
    path: '/tools/subdomain-finder',
    name: 'CT Subdomain & CDN Illusion Scanner',
    title: 'Free Certificate Transparency Subdomain & Shadow API TLS Scanner — QuantaFeed',
    description:
      'Discover hidden subdomains via Certificate Transparency logs and live-probe api.*, auth.*, vpn.*, and mail.* for TLS 1.3 post-quantum readiness to expose The CDN Illusion.',
    h1: 'Certificate Transparency Subdomain & CDN Illusion Scanner',
    lead: 'Most websites pass homepage PQC tests only because of Cloudflare or Fastly. QuantaFeed discovers operational subdomains via Certificate Transparency (crt.sh) and probes every reachable host live.',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'Parallel high-value operational probes (api., auth., sso., login., vpn., mail., admin., staging.).',
      'Certificate Transparency log discovery (crt.sh with Cert Spotter fallback) to uncover shadow endpoints.',
      'Side-by-side apex vs. operational surface diff quantifying The CDN Illusion gap.',
      'Per-host negotiated TLS group, certificate chain, and copy-paste openssl verification commands.',
    ],
    faqs: [
      {
        q: 'What is The CDN Illusion?',
        a: 'The CDN Illusion happens when a marketing homepage behind Cloudflare, Fastly, or Vercel negotiates X25519MLKEM768 while real operational endpoints (api.*, auth.*, vpn.*, mail.*) remain exposed on classical 256-bit ECC.',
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
    title: 'Free MTA-STS, DANE & Email TLS Checker + Policy Generator — QuantaFeed',
    description:
      'Check your domain’s _mta-sts TXT record, HTTPS policy file, DANE/TLSA records, and MX STARTTLS — plus generate a ready-to-deploy mta-sts.txt policy in one click.',
    h1: 'Free MTA-STS, DANE & Email TLS Checker + Policy Generator',
    lead: 'Verify whether inbound company email enforces encrypted TLS delivery via MTA-STS and DANE/TLSA, and generate a compliant mta-sts.txt policy + _mta-sts DNS record in seconds.',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'DNS-over-HTTPS lookup of _mta-sts.<domain> TXT record and live HTTPS fetch of /.well-known/mta-sts.txt.',
      'Checks enforcement mode (enforce vs testing vs none), max_age, and MX wildcard alignment.',
      'Inspects DANE/TLSA records on MX targets alongside SPF, DMARC, and opportunistic STARTTLS.',
      'Includes an interactive 1-click MTA-STS policy file and DNS TXT record generator.',
    ],
    faqs: [
      {
        q: 'Why does MTA-STS matter for post-quantum security?',
        a: 'Without MTA-STS or DANE, an active attacker can strip STARTTLS on SMTP connections and force plaintext email delivery—making even post-quantum TLS upgrades ineffective for mail transport.',
      },
    ],
    relatedFixSlugs: ['mta-sts-missing-policy', 'dkim-1024-bit-rsa-upgrade'],
  },
  {
    slug: 'dnssec-checker',
    path: '/tools/dnssec-checker',
    name: 'DNSSEC Algorithm & Quantum Auditor',
    title: 'Free DNSSEC Checker & DNSKEY Quantum Algorithm Auditor — QuantaFeed',
    description:
      'Inspect any domain’s DNSSEC AD validation flag and DNSKEY signing algorithms (ECDSA P-256 Alg 13, Ed25519 Alg 15, P-384 Alg 14, RSA) against NSA PP-26-4956.',
    h1: 'Free DNSSEC Validation & DNSKEY Algorithm Checker',
    lead: 'Check whether DNSSEC is enabled and authenticated (AD flag) via DNS-over-HTTPS, and inspect your zone’s DNSKEY algorithms for 256-bit ECC vs. P-384 / RSA-3072+ transition readiness.',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'DNS-over-HTTPS DNSKEY and AD (Authenticated Data) validation check.',
      'Decodes IANA DNSSEC algorithm IDs (Alg 8 RSA/SHA-256, Alg 13 ECDSAP256SHA256, Alg 14 ECDSAP384SHA384, Alg 15 ED25519).',
      'Flags missing DNSSEC zones and 256-bit ECC signing keys slated for post-quantum rollover.',
    ],
    faqs: [
      {
        q: 'Are DNSSEC Algorithm 13 (P-256) and Algorithm 15 (Ed25519) quantum-safe?',
        a: 'No. Both rely on 256-bit elliptic curves. While DNSSEC PQC standards are still finalizing through IETF, Algorithm 14 (ECDSAP384SHA384) serves as a CNSA 1.0 interim stopgap.',
      },
    ],
    relatedFixSlugs: ['dnssec-algorithm-13-pqc', 'mta-sts-missing-policy'],
  },
  {
    slug: 'dkim-checker',
    path: '/tools/dkim-checker',
    name: 'DKIM Key Size & Algorithm Checker',
    title: 'Free DKIM Public Key Size & Quantum Risk Checker — QuantaFeed',
    description:
      'Decode DKIM TXT records (p= SPKI keys) across common selectors to check RSA-1024, RSA-2048, RSA-3072+, and RFC 8463 Ed25519 key strength instantly.',
    h1: 'Free DKIM Public Key Size & Algorithm Checker',
    lead: 'Probe your domain’s DKIM TXT selectors, decode the base64 p= SubjectPublicKeyInfo ASN.1 structure, and catch weak 1024-bit RSA or legacy email signing keys before they break compliance.',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'Checks common DKIM selectors (google, selector1, selector2, s1, s2, k1, default, mail, dkim) via DoH.',
      'Decodes ASN.1 SPKI key material in p= to measure exact RSA modulus bit length (1024 vs 2048 vs 3072/4096) and Ed25519.',
      'Flags critically weak 1024-bit RSA DKIM keys and maps upgrade steps for Google Workspace, M365, and SendGrid.',
    ],
    faqs: [
      {
        q: 'Is a 1024-bit RSA DKIM key still safe?',
        a: 'No — 1024-bit RSA is weak even against classical adversaries and fails modern deliverability and NSA PP-26-4956 baselines. Rotate immediately to at least RSA-2048 (or RSA-3072 where supported).',
      },
    ],
    relatedFixSlugs: ['dkim-1024-bit-rsa-upgrade', 'mta-sts-missing-policy'],
  },
  {
    slug: 'jwks-checker',
    path: '/tools/jwks-checker',
    name: 'OIDC / OAuth JWKS Quantum Checker',
    title: 'Free OIDC / OAuth JWKS Endpoint & Login Token Quantum Checker — QuantaFeed',
    description:
      'Discover /.well-known/openid-configuration and RFC 8414 OAuth JWKS endpoints across your domain and auth subdomains. Grade every published signing key (ES256, RS256, Ed25519, ML-DSA) and catch leaked secrets.',
    h1: 'Free OIDC / OAuth JWKS Security & Quantum Signing Checker',
    lead: 'Even if your CDN upgrades TLS to ML-KEM, an exposed OIDC signing key lets a quantum attacker forge logins for any user. QuantaFeed discovers and grades every published JWKS key automatically.',
    cliExample: 'npx quantafeed-pqc-scan domain example.com',
    whatItChecks: [
      'Discovers /.well-known/openid-configuration and /.well-known/oauth-authorization-server on apex and auth/login/sso/id/accounts subdomains.',
      'Fetches jwks_uri over an SSRF-pinned HTTPS client and grades every key (RSA bit size, P-256/P-384, Ed25519, ML-DSA).',
      'Critically flags any JWKS accidentally publishing private (`d`) or shared-secret (`k`) key parameters (values never stored).',
    ],
    faqs: [
      {
        q: 'Why audit JWKS endpoints if TLS 1.3 ML-KEM is already enabled?',
        a: 'TLS protects data in transit, while OIDC/JWKS keys sign identity tokens (ID tokens & JWTs). A quantum attacker who recovers a classical ES256 or RSA-2048 signing key can forge arbitrary sessions.',
      },
    ],
    relatedFixSlugs: ['jwt-es256-rs256-quantum-migration'],
  },
  {
    slug: 'cbom-generator',
    path: '/tools/cbom-generator',
    name: 'Open-Source CycloneDX 1.6 CBOM Generator',
    title: 'Free Open-Source CycloneDX 1.6 CBOM Generator (CLI & Web) — QuantaFeed',
    description:
      'Generate a standards-compliant CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for your domains, servers, SSH keys, and source code with one command: npx quantafeed-pqc-scan --cbom.',
    h1: 'Free Open-Source CycloneDX 1.6 CBOM Generator',
    lead: 'Create an audit-ready CycloneDX 1.6 CBOM JSON inventory covering live TLS endpoints, certificates, SSH keys, IaC configs, and codebase crypto libraries — zero signup, 100% open source, CI/CD ready.',
    cliExample: 'npx quantafeed-pqc-scan --ci --fail-on exposed --cbom --out cbom.json',
    whatItChecks: [
      'Emits valid CycloneDX 1.6 cryptographic-asset components with algorithm properties, key sizes, and PQC verdicts.',
      'Scans both Layer 1 (live domains/subdomains/TLS/DNSSEC/JWKS) and Layer 2 (offline codebases, Nginx, Terraform, Kubernetes, ~/.ssh).',
      'Built-in CI/CD pipeline gate (`--ci --fail-on exposed`) returns exit code 2 on policy breach.',
      'Zero telemetry, zero native dependencies, MIT-licensed pure TypeScript.',
    ],
    faqs: [
      {
        q: 'What is a CycloneDX CBOM?',
        a: 'A Cryptographic Bill of Materials (CBOM) extends CycloneDX 1.6 SBOMs to inventory every cryptographic algorithm, certificate, key, and protocol in your stack so security teams can plan and track CNSA 2.0 / NIST PQC migration.',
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
    title: 'Free Local WireGuard wg0.conf Quantum PresharedKey Auditor — QuantaFeed',
    description:
      'Audit WireGuard configs 100% locally in your browser or CLI to check whether every [Peer] block includes a 256-bit symmetric PresharedKey for post-quantum HNDL defense.',
    h1: '100% Local WireGuard Post-Quantum PresharedKey Checker',
    lead: 'Standard WireGuard relies on Curve25519 (X25519) for session handshakes. Adding a 256-bit symmetric PresharedKey per peer adds post-quantum defense against Harvest-Now-Decrypt-Later attacks.',
    cliExample: 'npx quantafeed-pqc-scan scan ./wireguard',
    whatItChecks: [
      'Parses WireGuard INI configs 100% locally in the browser or offline CLI.',
      'Checks every [Peer] stanza for a configured PresharedKey entry.',
      'Automatic Private Key Shield ensures PrivateKey values are never uploaded or stored.',
    ],
    faqs: [
      {
        q: 'Does WireGuard PresharedKey make a tunnel quantum-resistant?',
        a: 'Yes — mixing a high-entropy 256-bit symmetric PresharedKey (`wg genpsk`) into WireGuard’s Noise handshake protects recorded traffic against Shor’s algorithm attacks on Curve25519.',
      },
    ],
    relatedFixSlugs: ['wireguard-presharedkey-quantum-protection'],
  },
];

export const FIX_PAGES: readonly FixPageSpec[] = [
  {
    slug: 'enable-x25519mlkem768-nginx',
    path: '/fix/enable-x25519mlkem768-nginx',
    stack: 'Nginx + OpenSSL 3.5',
    title: 'How to Enable X25519MLKEM768 Post-Quantum TLS 1.3 in Nginx — QuantaFeed',
    description:
      'Step-by-step guide to enabling RFC 10024 hybrid post-quantum TLS 1.3 (X25519MLKEM768) in Nginx with OpenSSL 3.5+, removing classical-only ssl_ecdh_curve pins, and verifying with openssl s_client.',
    h1: 'How to Enable X25519MLKEM768 Post-Quantum TLS in Nginx',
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
    verifyCmd: 'openssl s_client -connect yourdomain.com:443 -servername yourdomain.com -tls1_3 -groups X25519MLKEM768 </dev/null | grep -i "Server Temp Key"',
    faqs: [
      {
        q: 'Why does Nginx still negotiate X25519 after upgrading OpenSSL to 3.5?',
        a: 'Usually an older config file pins `ssl_ecdh_curve X25519:prime256v1;` which overrides OpenSSL 3.5 defaults. Update or remove that legacy directive and reload Nginx.',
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
      'Your Cloudflare homepage already negotiates X25519MLKEM768, but DNS-only subdomains and origin hops often remain on classical ECC. Here is how to enable end-to-end PQC.',
    h1: 'Fix The CDN Illusion: Cloudflare Edge-to-Origin Post-Quantum TLS',
    summary:
      'Proxy exposed operational subdomains or upgrade origin TLS stacks to OpenSSL 3.5+ and enable Cloudflare Automatic Origin Post-Quantum Encryption.',
    symptom: 'Marketing apex passes with X25519MLKEM768 behind Cloudflare while api.*, auth.*, or origin servers remain on classical X25519/P-256.',
    configSnippet: `# 1. Enable Cloudflare Origin PQC via API (Zero-Downtime):
curl -X PATCH "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/settings/origin_pq" \\
  -H "Authorization: Bearer $CF_API_TOKEN" \\
  -H "Content-Type: application/json" \\
  --data '{"value":"on"}'

# 2. Enforce TLS 1.3 minimum on edge zones where legacy clients aren't required:
# SSL/TLS -> Edge Certificates -> Minimum TLS Version -> TLS 1.3
# 3. Audit every DNS-only (grey-cloud) api.*/auth.*/vpn.* host directly.`,
    verifyCmd: 'npx quantafeed-pqc-scan domain yourdomain.com',
    faqs: [
      {
        q: 'Does turning on Cloudflare proxy protect my origin connection?',
        a: 'Only if both Cloudflare-to-Origin PQC is enabled AND your origin server itself supports TLS 1.3 ML-KEM (OpenSSL 3.5+, Go 1.24+, Caddy 2.10+, or Envoy 1.33+).',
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
      'Update AWS Application Load Balancer and CloudFront TLS security policies in Terraform or AWS CLI to negotiate hybrid post-quantum X25519MLKEM768.',
    h1: 'Enable Post-Quantum TLS on AWS ALB & CloudFront (Terraform)',
    summary:
      'Switch legacy ELBSecurityPolicy-2016-08 / TLS13-1-2 policies to AWS post-quantum TLS 1.3 policies on ALBs and CloudFront distributions.',
    symptom: 'AWS ALB or CloudFront endpoints negotiate classical X25519 or secp256r1 and allow TLS 1.2 downgrades.',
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
    verifyCmd: 'openssl s_client -connect api.yourdomain.com:443 -servername api.yourdomain.com -tls1_3 -groups X25519MLKEM768 </dev/null',
    faqs: [
      {
        q: 'Will enabling AWS ALB PQ TLS policy break older browsers?',
        a: 'No. Hybrid ML-KEM policies negotiate X25519MLKEM768 with modern Chrome, Firefox, Safari, and Edge clients while gracefully falling back to classical TLS 1.3 for older clients.',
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
      'Caddy 2.10+ built with Go 1.24+ enables X25519MLKEM768 automatically unless curves are pinned. Learn how to upgrade and harden your Caddyfile.',
    h1: 'Enable Post-Quantum TLS 1.3 in Caddy (Go 1.24+)',
    summary:
      'Upgrade to Caddy 2.10+ (compiled with Go 1.24+) and remove any pinned classical curves block so X25519MLKEM768 negotiates automatically.',
    symptom: 'Older Caddy builds or pinned curves directives force classical X25519/P-256 key exchange.',
    configSnippet: `# Caddyfile (Caddy >= 2.10 built with Go >= 1.24)
yourdomain.com {
  tls {
    protocols tls1.3
    # Remove any classical-only 'curves x25519 secp256r1' line!
    # Go 1.24+ automatically prefers X25519MLKEM768.
  }
  reverse_proxy 127.0.0.1:8080
}`,
    verifyCmd: 'caddy version && openssl s_client -connect yourdomain.com:443 -servername yourdomain.com -tls1_3 -groups X25519MLKEM768 </dev/null',
    faqs: [
      {
        q: 'Does Caddy enable X25519MLKEM768 by default?',
        a: 'Yes, starting with Caddy compiled on Go 1.24+, crypto/tls advertises and prefers X25519MLKEM768 automatically unless overridden.',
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
      'Configure Envoy Proxy 1.33+ DownstreamTlsContext ecdh_curves to enable BoringSSL hybrid X25519MLKEM768 post-quantum key exchange.',
    h1: 'Enable X25519MLKEM768 Post-Quantum TLS in Envoy Proxy',
    summary:
      'Upgrade Envoy to 1.33+ (BoringSSL with FIPS 203 ML-KEM) and configure ecdh_curves to prioritize X25519MLKEM768.',
    symptom: 'Envoy ingress gateways negotiate classical X25519 due to outdated BoringSSL or pinned ecdh_curves.',
    configSnippet: `# envoy.yaml (Envoy >= 1.33)
common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_3
    ecdh_curves:
      - X25519MLKEM768
      - X25519
      - P-384`,
    verifyCmd: 'openssl s_client -connect api.yourdomain.com:443 -servername api.yourdomain.com -tls1_3 -groups X25519MLKEM768 </dev/null',
    faqs: [
      {
        q: 'Does Istio / Envoy Gateway inherit this setting?',
        a: 'Yes — once the underlying Envoy proxy image is 1.33+, setting ecdhCurves with X25519MLKEM768 enables hybrid ML-KEM at the ingress gateway.',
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
      'Configure HAProxy linked against OpenSSL 3.5+ with ssl-default-bind-curves X25519MLKEM768 for hybrid post-quantum TLS 1.3.',
    h1: 'Enable X25519MLKEM768 Post-Quantum TLS in HAProxy',
    summary:
      'Link HAProxy against OpenSSL 3.5+ and set ssl-default-bind-curves to include X25519MLKEM768.',
    symptom: 'HAProxy load balancers negotiate classical ECDHE curves instead of hybrid ML-KEM.',
    configSnippet: `# /etc/haproxy/haproxy.cfg (requires HAProxy linked with OpenSSL >= 3.5)
global
  ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets
  ssl-default-bind-curves X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1`,
    verifyCmd: 'haproxy -vv | grep -i openssl && openssl s_client -connect yourdomain.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null',
    faqs: [
      {
        q: 'How do I check which OpenSSL version HAProxy uses?',
        a: 'Run `haproxy -vv | grep -i openssl`. You need OpenSSL 3.5.0 or newer for native ML-KEM support.',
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
      'Fix pinned CurvePreferences in Go crypto/tls so Go 1.24+ servers and clients negotiate tls.X25519MLKEM768 automatically.',
    h1: 'Enable X25519MLKEM768 Post-Quantum TLS in Go 1.24+',
    summary:
      'Upgrade your toolchain to Go 1.24+ and include tls.X25519MLKEM768 first in tls.Config.CurvePreferences (or leave CurvePreferences nil).',
    symptom: 'Go services compiled on Go <= 1.23 or with hardcoded CurvePreferences{tls.X25519, tls.CurveP256} cannot negotiate ML-KEM.',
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
        q: 'Does Go 1.24 enable X25519MLKEM768 by default?',
        a: 'Yes — when CurvePreferences is unset (nil), Go 1.24+ negotiates X25519MLKEM768 automatically. Problems occur when legacy code hardcodes CurvePreferences.',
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
      'RFC 10024 hybrid ML-KEM only works in TLS 1.3. Leaving TLS 1.2 enabled lets legacy clients or downgrade paths fall back to quantum-vulnerable classical key exchange.',
    h1: 'Eliminate TLS 1.2 Classical Downgrade Exposure',
    summary:
      'Disable TLS 1.0/1.1 immediately and plan a TLS 1.3-only policy on API, auth, and internal endpoints where legacy clients are not required.',
    symptom: 'Server negotiates X25519MLKEM768 on TLS 1.3 but still accepts TLS 1.2 handshakes with classical ECDHE.',
    configSnippet: `# Nginx: enforce TLS 1.3 on modern API / auth virtual hosts
ssl_protocols TLSv1.3;

# Check whether a host still accepts TLS 1.2:
openssl s_client -connect api.yourdomain.com:443 -servername api.yourdomain.com -tls1_2 </dev/null`,
    verifyCmd: 'openssl s_client -connect api.yourdomain.com:443 -tls1_2 </dev/null',
    faqs: [
      {
        q: 'Can TLS 1.2 use ML-KEM?',
        a: 'No. IETF RFC 10024 hybrid ML-KEM key exchange is defined exclusively for TLS 1.3.',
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
      'Why OpenSSH 10.1+ prints the post-quantum key exchange warning, how to enable mlkem768x25519-sha256 on sshd_config, and how to test any host live.',
    h1: 'Fix OpenSSH Post-Quantum Key Exchange Warning (mlkem768x25519-sha256)',
    summary:
      'Upgrade sshd to OpenSSH 9.9+ (10.0+ recommended) and put mlkem768x25519-sha256 first in KexAlgorithms so SSH sessions resist Harvest-Now-Decrypt-Later.',
    symptom: 'OpenSSH 10.1+ warns: "WARNING: connection is not using a post-quantum key exchange algorithm. This session may be vulnerable to store now, decrypt later attacks."',
    configSnippet: `# /etc/ssh/sshd_config (requires OpenSSH >= 9.9, 10.0+ recommended)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256

# Test config and reload sshd:
sudo sshd -t && sudo systemctl reload ssh`,
    verifyCmd: 'npx quantafeed-pqc-scan ssh bastion.yourdomain.com',
    faqs: [
      {
        q: 'Does enabling mlkem768x25519-sha256 break older SSH clients?',
        a: 'No — listing curve25519-sha256 at the end of KexAlgorithms lets older clients connect while all OpenSSH 9.9+/10.x clients automatically upgrade to hybrid ML-KEM.',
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
      'Protect WireGuard Curve25519 VPN tunnels against quantum Harvest-Now-Decrypt-Later attacks by adding a 256-bit PresharedKey to every [Peer] block.',
    h1: 'Add Post-Quantum PresharedKey to WireGuard Tunnels',
    summary:
      'Generate a unique 256-bit symmetric key with `wg genpsk` and add `PresharedKey` to both sides of each WireGuard peer.',
    symptom: 'WireGuard [Peer] stanzas omit PresharedKey, leaving session key establishment protected only by classical Curve25519.',
    configSnippet: `# 1. Generate a unique 256-bit post-quantum symmetric key per peer:
wg genpsk > peer1.psk

# 2. Add to /etc/wireguard/wg0.conf under [Peer] on BOTH endpoints:
[Peer]
PublicKey = <PEER_PUBLIC_KEY>
PresharedKey = <OUTPUT_OF_WG_GENPSK>
AllowedIPs = 10.0.0.2/32`,
    verifyCmd: 'npx quantafeed-pqc-scan scan /etc/wireguard',
    faqs: [
      {
        q: 'Should every WireGuard peer share the same PresharedKey?',
        a: 'No — always generate a distinct PresharedKey per peer pair using `wg genpsk`.',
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
      'How to harden OIDC/OAuth JWKS login signers flagged under NSA PP-26-4956: short token TTLs, CNSA 1.0 interim PS384/ES384/RSA-3072+, and preparing for ML-DSA.',
    h1: 'Harden & Migrate JWT / OIDC Signers (ES256 / RS256) for PQC',
    summary:
      'Reduce JWT lifetimes, rotate away from 256-bit ECC / RSA-2048 signing keys toward CNSA 1.0 interim (ES384 / PS384 / RSA-3072+), and enable multi-kid JWKS rotation ahead of ML-DSA.',
    symptom: 'OIDC /.well-known/openid-configuration JWKS publishes ES256 (P-256), Ed25519, or RSA-2048 signing keys flagged by NSA PP-26-4956.',
    configSnippet: `// 1. Keep access token TTL short (5-15 min) + rotate signing keys via kid in JWKS
// 2. Interim CNSA 1.0 step before IdP ML-DSA support: ES384 (P-384) or PS384 (RSA-3072+)
// 3. Never expose private ('d') or symmetric ('k') JWK parameters in public jwks_uri
const jwtSignOptions = {
  algorithm: 'ES384', // CNSA 1.0 interim stopgap until JOSE ML-DSA rollout
  expiresIn: '15m',
  keyid: 'auth-2026-q4-p384',
};`,
    verifyCmd: 'npx quantafeed-pqc-scan domain yourdomain.com',
    faqs: [
      {
        q: 'Can I switch JWT signing to ML-DSA today?',
        a: 'IETF JOSE/COSE ML-DSA drafts are rolling out across identity providers. Until your IdP supports ML-DSA, shorten token lifetimes, support seamless multi-kid JWKS rotation, and move off RSA-2048 / ES256 to ES384 or RSA-3072+.',
      },
    ],
    relatedToolSlug: 'jwks-checker',
  },
  {
    slug: 'mta-sts-missing-policy',
    path: '/fix/mta-sts-missing-policy',
    stack: 'Email Transport (MTA-STS)',
    title: 'Fix Missing or Testing MTA-STS Policy to Prevent SMTP TLS Downgrades — QuantaFeed',
    description:
      'Deploy /.well-known/mta-sts.txt and the _mta-sts DNS TXT record to enforce encrypted inbound email delivery and stop STARTTLS downgrade attacks.',
    h1: 'Fix Missing MTA-STS Policy & Enforce Encrypted Email Delivery',
    summary:
      'Host an HTTPS policy file at https://mta-sts.yourdomain.com/.well-known/mta-sts.txt and publish _mta-sts and _smtp._tls DNS TXT records.',
    symptom: 'Domain has no _mta-sts record or stays in mode: testing, allowing passive or active STARTTLS downgrade on inbound mail.',
    configSnippet: `# 1. Host at https://mta-sts.yourdomain.com/.well-known/mta-sts.txt
version: STSv1
mode: enforce
mx: *.mail.protection.outlook.com
mx: aspmx.l.google.com
max_age: 604800

# 2. Publish DNS TXT records:
_mta-sts.yourdomain.com.  300 IN TXT "v=STSv1; id=20261204T010000"
_smtp._tls.yourdomain.com. 300 IN TXT "v=TLSRPTv1; rua=mailto:tls-reports@yourdomain.com"`,
    verifyCmd: 'curl -sS https://mta-sts.yourdomain.com/.well-known/mta-sts.txt',
    faqs: [
      {
        q: 'Should I start with mode: testing or mode: enforce?',
        a: 'Start with `mode: testing` + TLS-RPT (`_smtp._tls`) for 7–14 days to confirm zero MX mismatches, then switch to `mode: enforce` and bump the `id=` timestamp.',
      },
    ],
    relatedToolSlug: 'mta-sts-checker',
  },
  {
    slug: 'dkim-1024-bit-rsa-upgrade',
    path: '/fix/dkim-1024-bit-rsa-upgrade',
    stack: 'Email Signing (DKIM)',
    title: 'Upgrade Weak 1024-Bit RSA DKIM Keys to 2048-Bit / 3072-Bit — QuantaFeed',
    description:
      'Rotate legacy 1024-bit RSA DKIM selectors to 2048-bit or 3072-bit keys without breaking email deliverability.',
    h1: 'Upgrade Legacy 1024-Bit RSA DKIM Keys',
    summary:
      'Generate a new 2048-bit (or 3072-bit) DKIM key on a fresh selector, publish the TXT record, cut over signing, and retire the old 1024-bit selector after 7 days.',
    symptom: 'DKIM TXT record p= key decodes to 1024-bit RSA, which fails modern security and NSA PP-26-4956 baselines.',
    configSnippet: `# Generate a 3072-bit RSA DKIM keypair (CNSA 1.0 interim compatible)
openssl genrsa -out dkim-2026.private.pem 3072
openssl rsa -in dkim-2026.private.pem -pubout -out dkim-2026.public.pem

# Publish under a NEW selector (e.g. s2026._domainkey.yourdomain.com) before rotating:
# s2026._domainkey TXT "v=DKIM1; k=rsa; p=<BASE64_SPKI_WITHOUT_HEADERS>"`,
    verifyCmd: 'dig +short TXT selector1._domainkey.yourdomain.com',
    faqs: [
      {
        q: 'Does a 2048-bit or 3072-bit DKIM TXT record fit in DNS?',
        a: 'Yes — split the TXT record into 255-character quoted string chunks (most DNS providers like Cloudflare and Route 53 do this automatically).',
      },
    ],
    relatedToolSlug: 'dkim-checker',
  },
  {
    slug: 'dnssec-algorithm-13-pqc',
    path: '/fix/dnssec-algorithm-13-pqc',
    stack: 'DNSSEC Zone Signing',
    title: 'DNSSEC Algorithm 13 (P-256) & Post-Quantum DNSSEC Transition Guide — QuantaFeed',
    description:
      'How to enable DNSSEC, evaluate Algorithm 13/15 vs Algorithm 14 (P-384) interim hardening, and prepare for IETF post-quantum DNSSEC.',
    h1: 'Enable DNSSEC & Plan Post-Quantum DNSKEY Transition',
    summary:
      'Enable DNSSEC at your authoritative DNS provider and registrar DS record, and track Algorithm 14 (ECDSAP384SHA384) / IETF PQC DNSSEC migration.',
    symptom: 'Zone has DNSSEC disabled (unsigned) or uses 256-bit ECC (Alg 13 / Alg 15) with no rollover plan.',
    configSnippet: `# 1. Enable DNSSEC in Cloudflare / Route 53 / NS1 and copy the DS record to your registrar.
# 2. Verify AD (Authenticated Data) flag and DNSKEY algorithm:
dig +dnssec +multi yourdomain.com DNSKEY
dig +dnssec yourdomain.com A | grep -E "flags:|RRSIG"`,
    verifyCmd: 'dig +dnssec yourdomain.com DNSKEY',
    faqs: [
      {
        q: 'Why does QuantaFeed check DNSSEC?',
        a: 'DNSSEC authenticates MX, TXT (MTA-STS/DKIM), and TLSA (DANE) records—preventing DNS spoofing that could silently downgrade TLS and email security.',
      },
    ],
    relatedToolSlug: 'dnssec-checker',
  },
];

export const TOOL_PAGES_BY_SLUG = new Map<string, ToolPageSpec>(
  TOOL_PAGES.map((t) => [t.slug, t]),
);

export const FIX_PAGES_BY_SLUG = new Map<string, FixPageSpec>(
  FIX_PAGES.map((f) => [f.slug, f]),
);

export const NETWORK_TEST_SEO_SPEC = {
  path: '/network',
  title: 'Test Your Network & Device for Post-Quantum Encryption (X25519MLKEM768 & HTTP/3) — QuantaFeed',
  description:
    'Test whether your browser, Wi-Fi, VPN, firewall, and device handle post-quantum TLS 1.3 (X25519MLKEM768), ~16 KB cert flights, HTTP/3 (QUIC), >1,232-byte DNSSEC, and local ML-KEM / ML-DSA crypto speed.',
  h1: 'Test Your Network & Device for Post-Quantum Readiness',
  faqs: [
    {
      q: 'What does QuantaFeed test on my network?',
      a: 'It probes optional post-quantum TLS (X25519MLKEM768), a classical TLS control, a ~16 KB certificate flight, HTTP/3 (QUIC), and a >1,232-byte DNSSEC hostname, and benchmarks ML-KEM-768 and ML-DSA-65 locally on your device CPU.',
    },
    {
      q: 'Does the network test collect personal information or IP addresses?',
      a: 'No. When test endpoints are configured and GPC/DNT is not set, QuantaFeed stores only aggregate counts keyed by UTC day, country code, browser family and major version, test name, outcome, and latency bucket — never IP addresses, raw User-Agent strings, or exact timestamps. Public summaries require k >= 20.',
    },
  ] as FaqItem[],
} as const;
