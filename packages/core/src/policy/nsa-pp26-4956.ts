import type {
  CertChainInfo,
  CertInfo,
  PqcVerdict,
  RemediationDiff,
  TlsEndpointResult,
  TlsWireTrace,
} from '../types.js';

/**
 * NSA CNSA 2.0 initial transition deadline for software/firmware & networking equipment
 * cited in NSA Cybersecurity Advisory PP-26-4956 (Dec 2, 2026).
 */
export const CNSA2_DEADLINE_ISO = '2027-01-01T00:00:00Z';

const MS_PER_DAY = 86_400_000;

/**
 * Computes non-negative whole days remaining until the CNSA 2.0 Jan 1, 2027 milestone.
 */
export function getCnsa2DaysRemaining(now: Date = new Date()): number {
  const deadlineMs = Date.parse(CNSA2_DEADLINE_ISO);
  const diffMs = deadlineMs - now.getTime();
  if (diffMs <= 0) return 0;
  return Math.ceil(diffMs / MS_PER_DAY);
}

/**
 * Numeric rank for PqcVerdict ordering (0 = strongest, 3 = exposed, 4 = inconclusive).
 */
export function verdictRank(verdict: PqcVerdict): number {
  switch (verdict) {
    case 'CNSA_2_READY':
      return 0;
    case 'RFC_10024_HYBRID':
      return 1;
    case 'CNSA_1_INTERIM':
      return 2;
    case 'PP_26_4956_EXPOSED':
      return 3;
    case 'INCONCLUSIVE':
      return 4;
  }
}

/**
 * Returns the worst definitive verdict across a list of findings.
 * Ignores `INCONCLUSIVE` whenever at least one definitive verdict exists;
 * returns `INCONCLUSIVE` if the list is empty or exclusively `INCONCLUSIVE`.
 */
export function worstVerdict(verdicts: PqcVerdict[]): PqcVerdict {
  const definitive = verdicts.filter((v) => v !== 'INCONCLUSIVE');
  if (definitive.length === 0) return 'INCONCLUSIVE';

  let worst: PqcVerdict = definitive[0]!;
  let worstScore = verdictRank(worst);
  for (let i = 1; i < definitive.length; i++) {
    const candidate = definitive[i]!;
    const score = verdictRank(candidate);
    if (score > worstScore) {
      worst = candidate;
      worstScore = score;
    }
  }
  return worst;
}

/**
 * Identifies edge CDN / managed reverse-proxy providers from HTTP headers,
 * DNS CNAMEs, hostname conventions, or CDN-branded certificate issuers.
 */
export function detectCdnProvider(
  host: string,
  hints?: { server?: string; via?: string; cname?: string; issuer?: string },
): string | undefined {
  const h = host.toLowerCase();
  const server = (hints?.server ?? '').toLowerCase();
  const via = (hints?.via ?? '').toLowerCase();
  const cname = (hints?.cname ?? '').toLowerCase();
  const issuer = (hints?.issuer ?? '').toLowerCase();

  if (
    server.includes('cloudflare') ||
    cname.includes('cloudflare.net') ||
    cname.includes('cloudflare.com') ||
    issuer.includes('cloudflare') ||
    h === 'cloudflare.com' ||
    h.endsWith('.cloudflare.com')
  ) {
    return 'Cloudflare';
  }

  if (
    server.includes('vercel') ||
    cname.includes('vercel-dns.com') ||
    cname.includes('vercel.app') ||
    h === 'vercel.com' ||
    h.endsWith('.vercel.com')
  ) {
    return 'Vercel';
  }

  if (
    server.includes('netlify') ||
    cname.includes('netlify.app') ||
    cname.includes('netlify.com') ||
    h === 'netlify.com' ||
    h.endsWith('.netlify.com')
  ) {
    return 'Netlify';
  }

  if (
    server.includes('cloudfront') ||
    via.includes('cloudfront') ||
    cname.includes('cloudfront.net')
  ) {
    return 'CloudFront';
  }

  if (
    server.includes('fastly') ||
    via.includes('varnish') ||
    via.includes('fastly') ||
    cname.includes('fastly.net') ||
    cname.includes('fastlylb.net') ||
    h === 'fastly.com' ||
    h.endsWith('.fastly.com')
  ) {
    return 'Fastly';
  }

  if (
    server.includes('akamai') ||
    server.includes('akamaighost') ||
    via.includes('akamai') ||
    cname.includes('akamai') ||
    cname.includes('edgekey.net') ||
    cname.includes('edgesuite.net') ||
    cname.includes('akamaiedge.net') ||
    h === 'akamai.com' ||
    h.endsWith('.akamai.com')
  ) {
    return 'Akamai';
  }

  if (
    /^(?:gws|gfe|sffe|esf|uploadserver|google frontend)\b/.test(server) ||
    via.includes('google') ||
    cname.includes('ghs.googlehosted.com') ||
    cname.includes('googleusercontent.com') ||
    h === 'google.com' ||
    h.endsWith('.google.com')
  ) {
    return 'Google Front End';
  }

  if (
    server.includes('azure') ||
    server.includes('ecacc') ||
    server.includes('msedge') ||
    cname.includes('azurefd.net') ||
    cname.includes('azureedge.net') ||
    cname.includes('trafficmanager.net')
  ) {
    return 'Azure Front Door';
  }

  return undefined;
}

/**
 * Checks whether an X.509 certificate uses critically deprecated / broken cryptography
 * (RSA < 2048, DSA, EC < 256, MD5 or SHA-1 signatures) as opposed to standard WebPKI inventory.
 */
export function isCriticallyWeakCert(cert: CertInfo): boolean {
  const alg = cert.keyAlgorithm.toUpperCase();
  const sig = cert.signatureAlgorithm.toLowerCase();

  if (alg === 'DSA') return true;
  if (alg === 'RSA' && cert.keyBits > 0 && cert.keyBits < 2048) return true;
  if (alg === 'EC' && cert.keyBits > 0 && cert.keyBits < 256) return true;
  if (sig.includes('md5') || sig.includes('sha1') || sig.includes('sha-1')) return true;

  return false;
}

/**
 * Generates stack-matched, copy-pasteable before/after remediation diffs for a TLS endpoint
 * aligned with NSA Cybersecurity Advisory PP-26-4956 Action 2 & Action 4.
 */
export function buildTlsRemediations(
  host: string,
  cdnProvider: string | undefined,
  wire: TlsWireTrace | undefined,
  cert: CertChainInfo | undefined,
): RemediationDiff[] {
  const remediations: RemediationDiff[] = [];

  if (wire?.middleboxDropDetected) {
    remediations.push({
      id: `tls-middlebox-${host}`,
      title: 'Inspect firewall/WAF handling of fragmented RFC 10024 TLS 1.3 ClientHello packets',
      stack: cdnProvider ?? 'Network Edge / WAF',
      severity: 'medium',
      verdict: 'INCONCLUSIVE',
      clock: 'hndl_kex',
      summary:
        'Classical TLS 1.3 succeeded while the ~1.5 KB hybrid ML-KEM ClientHello timed out or reset. This usually indicates an inline DPI middlebox or WAF dropping multi-segment ClientHello records.',
      nsaClause: 'NSA PP-26-4956 Action 4 — Ensure network middleboxes permit TLS 1.3 hybrid PQ key shares',
      command: `openssl s_client -connect ${host}:${wire.port} -tls1_3 -groups X25519MLKEM768`,
      docsUrl: 'https://www.rfc-editor.org/rfc/rfc10024',
      watchOutFor:
        'Turning on ML-KEM before patching this WAF/DPI firewall will time out modern Chrome/Firefox/Safari handshakes (~1.5 KB ClientHello spans 2 TCP packets). Fix middlebox TLS reassembly first.',
    });
  }

  if (wire && !wire.middleboxDropDetected) {
    const group = wire.negotiatedGroup;
    const isPqcNegotiated = Boolean(group?.pqc && group.category !== 'deprecated_draft');

    if (!isPqcNegotiated) {
      const isFlaggedEcc256 =
        !group || group.category === 'ecc256_flagged' || group.category === 'weak_dh' || wire.negotiatedVersion !== 'TLSv1.3';
      const isDraft = group?.category === 'deprecated_draft';

      const severity = isFlaggedEcc256 ? 'high' : 'medium';
      const verdict: PqcVerdict = isFlaggedEcc256 ? 'PP_26_4956_EXPOSED' : 'CNSA_1_INTERIM';
      const clock = isFlaggedEcc256 ? 'immediate_ecc256' : 'hndl_kex';

      const observedDesc = group
        ? `${wire.negotiatedVersion} with ${group.name} (${group.hex})`
        : `${wire.negotiatedVersion} without post-quantum key exchange`;

      if (cdnProvider === 'Cloudflare') {
        remediations.push({
          id: `tls-pqc-cloudflare-${host}`,
          title: `Enable RFC 10024 X25519MLKEM768 on Cloudflare for ${host}`,
          stack: 'Cloudflare',
          severity,
          verdict,
          clock,
          summary: `${host} negotiated ${observedDesc}. Enable TLS 1.3 and Cloudflare Post-Quantum Encryption at both edge and origin.`,
          nsaClause: 'NSA PP-26-4956 Action 4 — Enable TLS 1.3 with ML-KEM hybrid key exchange (RFC 10024)',
          command:
            'curl -X PATCH "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/settings/tls_1_3" -H "Authorization: Bearer $CF_API_TOKEN" -H "Content-Type: application/json" --data \'{"value":"on"}\'',
          docsUrl: 'https://developers.cloudflare.com/ssl/post-quantum-cryptography/',
          watchOutFor:
            'Edge PQC is safe for browsers, but enabling Cloudflare Origin Post-Quantum Encryption requires an origin stack that accepts ~1.5 KB ClientHellos—verify any WAF or load balancer sitting in front of your origin first.',
        });
      } else if (cdnProvider === 'CloudFront') {
        remediations.push({
          id: `tls-pqc-aws-${host}`,
          title: `Upgrade AWS TLS policy on ${host} to a Post-Quantum TLS 1.3 policy`,
          stack: 'AWS ALB / CloudFront (Terraform)',
          severity,
          verdict,
          clock,
          summary: `${host} negotiated ${observedDesc}. Switch the listener/distribution policy to an AWS PQ TLS 1.3 security policy supporting X25519MLKEM768 / SecP384r1MLKEM1024.`,
          nsaClause: 'NSA PP-26-4956 Action 4 — Deploy ML-KEM hybrid TLS 1.3 key agreement',
          before: `resource "aws_lb_listener" "https" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}`,
          after: `resource "aws_lb_listener" "https" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"\n}`,
          docsUrl: 'https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html',
          watchOutFor:
            'Choosing a TLS13-1-2-PQ policy preserves classical fallback for legacy clients; switching straight to a TLS 1.3-only policy will reject TLS 1.2 webhooks, Java 8, and older embedded clients.',
        });
      } else {
        remediations.push({
          id: `tls-pqc-nginx-${host}`,
          title: isDraft
            ? `Upgrade deprecated Kyber draft (0x6399) to finalized RFC 10024 X25519MLKEM768 on ${host}`
            : `Enable RFC 10024 hybrid ML-KEM key exchange in TLS 1.3 for ${host}`,
          stack: cdnProvider ? `${cdnProvider} / Origin Nginx (OpenSSL 3.5+)` : 'Nginx (OpenSSL 3.5+)',
          severity,
          verdict,
          clock,
          summary: `${host} negotiated ${observedDesc}, leaving traffic exposed to Harvest-Now-Decrypt-Later (HNDL) and NSA PP-26-4956 classical ECC guidance. Upgrade OpenSSL >= 3.5 and advertise X25519MLKEM768 / SecP384r1MLKEM1024.`,
          nsaClause: 'NSA PP-26-4956 Action 2 & Action 4 — Eliminate 256-bit classical-only KEX; deploy RFC 10024 ML-KEM',
          before: `ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;`,
          after: `ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1;`,
          command: wire.opensslReproCmd,
          docsUrl: 'https://www.rfc-editor.org/rfc/rfc10024',
          watchOutFor:
            'ML-KEM grows the TLS 1.3 ClientHello to ~1.5 KB (2 TCP packets) and requires OpenSSL >= 3.5. Keep X25519/secp384r1 as fallback curves, and test behind any inline WAF/IPS before rolling out.',
        });

        remediations.push({
          id: `tls-pqc-caddy-${host}`,
          title: `Alternative: Enable native X25519MLKEM768 via Caddy 2.10+ (Go 1.24+)`,
          stack: 'Caddy / Go 1.24+',
          severity: 'info',
          verdict,
          clock,
          summary: `Caddy >= 2.10 compiled with Go >= 1.24 negotiates RFC 10024 X25519MLKEM768 automatically for TLS 1.3.`,
          nsaClause: 'NSA PP-26-4956 Action 4 — Enable TLS 1.3 hybrid post-quantum key exchange',
          before: `${host} {\n  tls {\n    protocols tls1.2 tls1.3\n  }\n}`,
          after: `${host} {\n  tls {\n    protocols tls1.3\n    curves x25519mlkem768 secp384r1\n  }\n}`,
          watchOutFor:
            'Dropping tls1.2 in Caddy blocks legacy TLS 1.2 clients; if you still serve older API integrations, keep protocols tls1.2 tls1.3 while enabling x25519mlkem768.',
        });
      }
    } else if (group?.category === 'rfc10024_hybrid') {
      const supportsCnsa2Group = wire.supportedPqcGroups.some(
        (g) => g.category === 'cnsa2_pure' || g.category === 'cnsa2_hybrid',
      );
      if (!supportsCnsa2Group) {
        remediations.push({
          id: `tls-cnsa2-upgrade-${host}`,
          title: `Optional CNSA 2.0 roadmap: Add MLKEM1024 / SecP384r1MLKEM1024 alongside ${group.name}`,
          stack: cdnProvider ?? 'TLS 1.3 Edge / Origin',
          severity: 'info',
          verdict: 'RFC_10024_HYBRID',
          clock: 'cnsa2_2027',
          summary: `${host} protects internet traffic with IETF RFC 10024 hybrid ${group.name} (${group.hex}). For strict National Security System (CNSA 2.0) compliance ahead of Jan 1, 2027, also enable MLKEM1024 (0x0202) or SecP384r1MLKEM1024 (0x11ed).`,
          nsaClause: 'NSA PP-26-4956 Action 4 — CNSA 2.0 ML-KEM-1024 target for NSS environments (Jan 2027)',
          before: `ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;`,
          after: `ssl_ecdh_curve SecP384r1MLKEM1024:MLKEM1024:X25519MLKEM768:secp384r1;`,
          watchOutFor:
            'Most browsers send a speculative X25519MLKEM768 key_share by default; putting MLKEM1024 ahead of it without keeping X25519MLKEM768 accepted can trigger an extra HelloRetryRequest round trip on every handshake.',
        });
      }
    }

    if (wire.tls12Supported) {
      const hasWeak = Boolean(wire.tls12WeakCiphers && wire.tls12WeakCiphers.length > 0);
      remediations.push({
        id: `tls-disable-12-${host}`,
        title: hasWeak
          ? `Remove weak TLS 1.2 ciphers (${wire.tls12WeakCiphers!.slice(0, 2).join(', ')}) and restrict to TLS 1.3`
          : `Phase out TLS 1.2 classical fallback on ${host} where clients allow`,
        stack: cdnProvider ?? 'Nginx / TLS Terminator',
        severity: hasWeak ? 'high' : 'medium',
        verdict: hasWeak ? 'PP_26_4956_EXPOSED' : 'CNSA_1_INTERIM',
        clock: hasWeak ? 'immediate_ecc256' : 'hndl_kex',
        summary: hasWeak
          ? `${host} accepts TLS 1.2 with weak non-PFS or CBC ciphers (${wire.tls12WeakCiphers!.join(', ')}). Active downgrade or legacy clients bypass TLS 1.3 PQC completely.`
          : `${host} still accepts TLS 1.2, which cannot negotiate RFC 10024 ML-KEM key exchange. Disable TLS 1.2 on API/internal endpoints once legacy client telemetry is clear.`,
        nsaClause: 'NSA PP-26-4956 Action 4 — Transition TLS endpoints to TLS 1.3 and retire legacy TLS 1.2',
        before: `ssl_protocols TLSv1.2 TLSv1.3;`,
        after: `ssl_protocols TLSv1.3;`,
        watchOutFor:
          'Disabling TLS 1.2 breaks legacy clients (old Android <10, Java 8, older embedded devices, legacy webhook senders). Check TLS 1.2 traffic logs for 7–14 days before shutting it off.',
      });
    }
  }

  if (cert) {
    const weakCerts = cert.chain.filter((c) => isCriticallyWeakCert(c));
    if (weakCerts.length > 0) {
      const firstWeak = weakCerts[0]!;
      remediations.push({
        id: `tls-cert-weak-${host}`,
        title: `Rotate critically weak X.509 certificate (${firstWeak.keyAlgorithm}-${firstWeak.keyBits} / ${firstWeak.signatureAlgorithm})`,
        stack: 'PKI / ACME Certificate',
        severity: 'critical',
        verdict: 'PP_26_4956_EXPOSED',
        clock: 'immediate_ecc256',
        summary: `Certificate for "${firstWeak.subject}" uses deprecated cryptography (${firstWeak.keyAlgorithm}-${firstWeak.keyBits}, signed with ${firstWeak.signatureAlgorithm}). Reissue immediately with ECDSA P-384 or RSA-3072+.`,
        nsaClause: 'NSA PP-26-4956 Action 2 — Immediately retire RSA < 2048, DSA, and SHA-1 certificates',
        command: `certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d ${host}`,
        watchOutFor:
          'If choosing RSA-4096 instead of ECDSA P-384, plan for ~4–6× higher TLS handshake CPU cost and ~1 KB larger certificate chains; if choosing P-384, confirm older embedded/Java clients trust the ECDSA issuer chain.',
      });
    } else if (
      (cert.leaf.keyAlgorithm === 'EC' && cert.leaf.keyBits === 256) ||
      (cert.leaf.keyAlgorithm === 'RSA' && cert.leaf.keyBits === 2048)
    ) {
      remediations.push({
        id: `tls-cert-interim-${host}`,
        title: `WebPKI inventory: ${cert.leaf.keyAlgorithm}-${cert.leaf.curve ?? cert.leaf.keyBits} leaf certificate (staged for ML-DSA CA adoption)`,
        stack: 'WebPKI / ACME',
        severity: 'info',
        verdict: 'CNSA_1_INTERIM',
        clock: 'pki_staged',
        summary: `Leaf certificate uses ${cert.leaf.keyAlgorithm} (${cert.leaf.curve ?? `${cert.leaf.keyBits}-bit`}). TLS certificate signatures are not vulnerable to Harvest-Now-Decrypt-Later, and public WebPKI CAs are still staging ML-DSA issuance. For CNSA 1.0 interim alignment today, rotate ACME leaf keys to P-384 or RSA-3072.`,
        nsaClause: 'NSA PP-26-4956 Action 2 — Use P-384 / RSA >= 3072 as CNSA 1.0 interim until ML-DSA PKI is available',
        before: `certbot certonly --key-type ecdsa --elliptic-curve secp256r1 -d ${host}`,
        after: `certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d ${host}`,
        watchOutFor:
          'Avoid RSA-4096 unless required (~4–6× TLS CPU cost and bigger cert chains vs ECDSA P-384). Wait for public WebPKI CA support before trying ML-DSA certificates on public websites—and budget for 15–25 KB chains exceeding the 14.6 KB TCP first burst.',
      });
    }
  }

  return remediations;
}

/**
 * Generates a crisp, factual, non-alarmist vendor PQC readiness inquiry email
 * referencing NSA PP-26-4956, joint ASD/CISA/NSA vendor questions, and exact empirical
 * probe findings for the vendor's operational endpoint.
 */
export function buildVendorInquiryDraft(
  vendorName: string,
  operationalHost: string,
  domain: string,
  tlsResult: TlsEndpointResult,
): string {
  const wire = tlsResult.wire;
  const cert = tlsResult.cert?.leaf;
  const observedVersion = wire?.negotiatedVersion ?? 'TLS (probe inconclusive)';
  const observedGroup = wire?.negotiatedGroup
    ? `${wire.negotiatedGroup.name} (${wire.negotiatedGroup.hex})`
    : 'none observed';
  const observedCipher = wire?.negotiatedCipher ?? 'unknown';
  const tls12Note =
    wire === undefined
      ? 'unknown'
      : wire.tls12Supported
        ? 'enabled (classical fallback active)'
        : 'disabled';
  const certNote = cert
    ? `${cert.keyAlgorithm} ${cert.curve ?? `${cert.keyBits}-bit`} (${cert.signatureAlgorithm})`
    : 'not inspected';

  return [
    `Subject: Post-Quantum Cryptography (NSA PP-26-4956 / RFC 10024) Roadmap Inquiry — ${vendorName}`,
    '',
    `Hello ${vendorName} Security Team,`,
    '',
    `As part of our cryptographic inventory following NSA Cybersecurity Advisory PP-26-4956 (Dec 2, 2026) and joint ASD/CISA/NSA post-quantum vendor guidance, we audited third-party endpoints connected to ${domain}.`,
    '',
    `Observed Transport Telemetry (Live Probe):`,
    `- Endpoint: ${operationalHost}:${tlsResult.port}`,
    `- Negotiated Protocol: ${observedVersion}`,
    `- Negotiated Key Exchange Group: ${observedGroup}`,
    `- Negotiated Cipher Suite: ${observedCipher}`,
    `- TLS 1.2 Fallback: ${tls12Note}`,
    `- Leaf Certificate: ${certNote}`,
    `- Current Assessment: ${tlsResult.verdict}`,
    '',
    `Could you please share brief written answers to four standard readiness questions?`,
    `1. TLS 1.3 Hybrid PQC (RFC 10024): What is your timeline for enabling X25519MLKEM768 (0x11ec) and/or SecP384r1MLKEM1024 (0x11ed) on ${operationalHost} and data-plane API/auth endpoints?`,
    `2. CNSA 2.0 Readiness (Jan 1, 2027 milestone): Do you plan to support ML-KEM-1024 (0x0202) and ML-DSA (FIPS 204) for enterprise/regulated tenants?`,
    `3. 256-bit ECC Key & Token Hygiene: What is your migration plan for classical 256-bit ECC (P-256 / X25519 / Ed25519) used in JWT signing, webhook signatures, and service-to-service authentication?`,
    `4. Cryptographic Inventory: Can you provide a CycloneDX 1.6 CBOM or formal PQC roadmap document for our security review?`,
    '',
    `Thank you for your partnership and transparency.`,
    '',
    `Best regards,`,
    `Security Engineering — ${domain}`,
  ].join('\n');
}
