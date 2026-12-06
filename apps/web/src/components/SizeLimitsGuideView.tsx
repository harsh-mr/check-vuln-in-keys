import { AlertTriangle, Cpu, Database, Globe, KeyRound, Mail, ShieldAlert, Terminal } from 'lucide-react';
import { CopyButton } from './VerdictBadge';

interface SizeLimitsGuideViewProps {
  onScanExample: (domain: string) => void;
  onOpenDemo: () => void;
  onNavigatePath?: (path: string) => void;
}

const FAILURE_MATRIX = [
  {
    surface: 'DNSSEC UDP MTU',
    limit: '1,232 bytes (DNS Flag Day 2020 EDNS0)',
    classical: 'ECDSA P-256 DNSKEY ≈ 320–450 B',
    pqcOrInterim: 'RSA-4096 ≈ 1,700 B · ML-DSA-44 ≈ 3,900+ B',
    whatBreaks:
      'UDP IP fragmentation & packet drops behind restrictive firewalls; authoritative DNS servers that block TCP/53 fail resolution completely.',
    howToCheck: 'QuantaFeed measures DNSKEY & signed SOA wire bytes and tests authoritative TCP/53 fallback.',
  },
  {
    surface: 'DKIM TXT Records',
    limit: '255 bytes per quoted DNS TXT string (RFC 1035)',
    classical: 'RSA-1024 = 1 chunk (~230 B)',
    pqcOrInterim: 'RSA-2048 = 2 chunks (~420 B) · RSA-3072 = 3 chunks (~600 B)',
    whatBreaks:
      'Copy-pasting into DNS panels without splitting chunks causes silent truncation, stray quotes, or broken base64 — every outbound email fails DKIM.',
    howToCheck:
      'QuantaFeed preserves raw TXT chunks, verifies SPKI DER reassembly, and prints an `openssl pkey` verify-after-rotating command.',
  },
  {
    surface: 'TLS First-Burst & Middleboxes',
    limit: '14,600 B TCP IW10 window · ~1,460 B single-packet ClientHello',
    classical: 'ClientHello ~250 B · ECDSA chain ~2.6 KB',
    pqcOrInterim: 'X25519MLKEM768 ClientHello ~1.58 KB · ML-DSA-65 chain ~11–14 KB',
    whatBreaks:
      'Legacy corporate DPI firewalls drop/stall ClientHellos spanning >1 TCP packet; chains exceeding 14.6 KB add a full extra RTT to every new TLS handshake.',
    howToCheck:
      'QuantaFeed probes wire ClientHello acceptance (middlebox drop + HRR) and totals wire cert-chain DER bytes against 14,600 B IW10.',
  },
  {
    surface: 'JWT Cookies & HTTP Headers',
    limit: '4,096 B browser cookie · 8,192 B Nginx/ALB/CDN header default',
    classical: 'ES256 / RS256 JWT ≈ 600–900 B',
    pqcOrInterim: 'ML-DSA-44 ≈ 3.8 KB · ML-DSA-65 ≈ 5.0 KB · ML-DSA-87 ≈ 6.7 KB',
    whatBreaks:
      'Browsers silently drop cookies > 4,096 B (broken logins); Nginx/Envoy/ALB return HTTP 400/431 when Authorization + Cookie headers pass 8 KB.',
    howToCheck:
      'Paste any JWT in QuantaFeed (100% browser-local) or check Logins tab for exact ML-DSA-44/65/87 cookie & header headroom.',
  },
  {
    surface: 'Embedded TLS Buffers',
    limit: 'MBEDTLS_SSL_IN_CONTENT_LEN (often 4096 B) · wolfSSL FP_MAX_BITS',
    classical: 'RSA-2048 fits 4096 B buffer & FP_MAX_BITS=4096',
    pqcOrInterim: 'RSA-4096 needs FP_MAX_BITS >= 8192 · PQC TLS needs 16,384 B',
    whatBreaks:
      'IoT/MCU TLS handshakes abort with MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL or RSA math failure when servers rotate certs or enable ML-KEM.',
    howToCheck: 'Run `npx quantafeed-pqc-scan` locally or scan a GitHub repo to flag small embedded TLS buffer caps.',
  },
  {
    surface: 'Database Columns & 32-bit time_t',
    limit: 'VARCHAR(512/1024) · PostgreSQL 2,704 B B-tree index · 2038-01-19',
    classical: '64 B ECDSA sig / 256 B RSA-2048 sig',
    pqcOrInterim: 'ML-DSA-65 sig = 4,412 B base64 · 15-year CA certs expire > 2038',
    whatBreaks:
      'INSERT/UPDATE fails with string-truncation errors on ML-DSA keys/tokens; 32-bit time_t / MySQL TIMESTAMP wraps negative on 2038-01-19.',
    howToCheck: 'QuantaFeed CLI scans SQL/Prisma/ORM schemas, C/C++ builds (`_TIME_BITS=64`), and X.509 cert validity past 2038.',
  },
  {
    surface: 'Hardware (TPM, YubiKey, PKCS#11, OpenSSL)',
    limit: 'OpenSSL >= 3.5 for ML-DSA · YubiKey >= 5.7 for RSA-3072/4096',
    classical: 'TPM 2.0 & YubiKey < 5.7 cap at RSA-2048 / ECC P-384',
    pqcOrInterim: 'ML-DSA/ML-KEM requires OpenSSL 3.5+ or PQC-capable HSM firmware',
    whatBreaks:
      'Issuing RSA-3072/4096 PIV certs to YubiKey < 5.7 fails on import; deploying ML-DSA config on OpenSSL < 3.5 fails at service startup.',
    howToCheck: 'Run `npx quantafeed-pqc-scan` locally for non-blocking TPM, YubiKey/PIV, PKCS#11, and OpenSSL 3.5+ provider checks.',
  },
];

export function SizeLimitsGuideView({
  onScanExample,
  onOpenDemo,
  onNavigatePath,
}: SizeLimitsGuideViewProps) {
  return (
    <article className="area-page-stack" aria-label="PQC size limits and upgrade compatibility guide">
      <div className="page-header-row">
        <div>
          <span className="qf-eyebrow mono">UPGRADE SAFETY FIELD GUIDE · DEC 2026</span>
          <h1 className="page-h1">Will the Post-Quantum Fix Break Something?</h1>
          <p className="page-sub">
            Why larger keys and signatures break DNS, DKIM, TLS middleboxes, browser cookies, embedded buffers,
            databases, hardware tokens, and 32-bit timestamps — and how QuantaFeed checks every limit before you roll out.
          </p>
        </div>
        <div className="page-header-actions no-print">
          <button type="button" className="qf-btn-white" onClick={onOpenDemo}>
            Inspect demo report
          </button>
          <button
            type="button"
            className="qf-pill-btn"
            onClick={() => onScanExample('cloudflare.com')}
          >
            Scan live domain
          </button>
        </div>
      </div>

      <section className="qf-table-card" aria-label="Complete PQC size and compatibility limit matrix">
        <div className="qf-table-card-head">
          <h2 className="qf-table-card-title">Every hard limit that post-quantum &amp; CNSA upgrades hit</h2>
        </div>
        <div className="table-scroll">
          <table className="qf-clean-table">
            <thead>
              <tr>
                <th>Layer</th>
                <th>Hard Limit</th>
                <th>Classical vs. Upgraded Size</th>
                <th>What Breaks</th>
              </tr>
            </thead>
            <tbody>
              {FAILURE_MATRIX.map((row) => (
                <tr key={row.surface}>
                  <td className="cell-strong">{row.surface}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{row.limit}</td>
                  <td style={{ fontSize: 12.5 }}>
                    <div className="cell-muted">{row.classical}</div>
                    <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-primary)', marginTop: 2 }}>
                      {row.pqcOrInterim}
                    </div>
                  </td>
                  <td style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                    <div>{row.whatBreaks}</div>
                    <div style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 4 }}>
                      {row.howToCheck}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="qf-compat-grid" aria-label="Deep dive checklists by subsystem">
        <div className="qf-compat-card">
          <h2 className="qf-compat-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <Mail size={15} strokeWidth={1.8} />
            <span>1. DNSSEC 1,232 B UDP MTU &amp; DKIM Split TXT</span>
          </h2>
          <p className="qf-compat-sub">
            DNS Flag Day 2020 standardized 1,232-byte EDNS0 UDP payloads to prevent IPv6/IPv4 fragmentation.
            ECDSA P-256/P-384 DNSKEY answers stay around 350–500 bytes, while RSA-4096 pushes DNSKEY answers to ~1,700 bytes
            and ML-DSA-44 exceeds 3,900 bytes — forcing TCP/53 fallback. For DKIM, RFC 1035 caps each TXT string at 255 bytes:
            rotating to RSA-2048 or RSA-3072 requires multi-chunk quoting and an immediate post-rotation reassembly test.
          </p>
          <div className="watch-out-strip">
            <AlertTriangle size={14} strokeWidth={1.9} aria-hidden="true" />
            <span>
              <strong>Watch out for:</strong> Never enable DNSSEC PQC early (wait for IETF DNSOP standards), confirm authoritative
              nameservers answer over TCP/53 before moving to larger keys, and always verify split DKIM TXT records with{' '}
              <code>dig +short TXT selector._domainkey.domain</code> + <code>openssl pkey -pubin</code>.
            </span>
          </div>
        </div>

        <div className="qf-compat-card">
          <h2 className="qf-compat-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <Globe size={15} strokeWidth={1.8} />
            <span>2. TLS First-Burst (14.6 KB IW10), HTTP/3 QUIC 3× Limit &amp; Middleboxes</span>
          </h2>
          <p className="qf-compat-sub">
            Hybrid X25519MLKEM768 grows the TLS 1.3 ClientHello from ~250 B to ~1,580 B (2 TCP segments). A small slice of
            legacy firewalls inspect only packet #1 and drop the connection. On the server side, the first TCP initial congestion
            window (IW10 ≈ 14,600 B) must hold ServerHello + ML-KEM ciphertext (~1,120 B) + the full certificate chain.
            Keeping classical fallback groups enabled prevents client lockouts while protecting modern browsers immediately.
          </p>
          <p className="qf-compat-sub" style={{ marginTop: 8 }}>
            <strong>HTTP/3 (QUIC) is even tighter:</strong> under RFC 9000 §8.1 anti-amplification rules, a QUIC server
            cannot send more than 3× the bytes it received before validating the client&apos;s address — about 3,600 B for a
            standard 1,200 B Initial packet. Once a certificate chain plus X25519MLKEM768 ciphertext pushes the server&apos;s
            first flight past ~3,600 B, QUIC pauses and waits for client validation, forcing an{' '}
            <strong>extra round trip on HTTP/3</strong> unless the chain is trimmed or the client pads its Initial flight.
          </p>
          <div className="watch-out-strip">
            <AlertTriangle size={14} strokeWidth={1.9} aria-hidden="true" />
            <span>
              <strong>Watch out for:</strong> RSA-4096 TLS leaf certs add 3–5× handshake signing CPU cost compared to ECDSA P-384
              and increase chain bytes — prefer ECDSA P-384 interim certs alongside X25519MLKEM768 key exchange.
            </span>
          </div>
        </div>

        <div className="qf-compat-card">
          <h2 className="qf-compat-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <KeyRound size={15} strokeWidth={1.8} />
            <span>3. ML-DSA JWTs vs. 4 KB Cookies &amp; 8 KB Headers</span>
          </h2>
          <p className="qf-compat-sub">
            An ML-DSA-44 signature is 2,420 bytes raw (~3,228 base64url chars); ML-DSA-65 is 3,309 B (~4,412 chars);
            ML-DSA-87 is 4,627 B (~6,172 chars). Even a modest 500-byte claims payload pushes ML-DSA-65/87 JWTs past the
            4,096 B browser cookie cap, and sending both an ID token and access token easily breaches Nginx/ALB&apos;s default
            8 KB request header buffer.
          </p>
          <div className="watch-out-strip">
            <AlertTriangle size={14} strokeWidth={1.9} aria-hidden="true" />
            <span>
              <strong>Watch out for:</strong> Move browser sessions to opaque server-side session cookies (BFF pattern) and raise
              reverse-proxy header buffers (<code>large_client_header_buffers 4 16k;</code>) before adopting ML-DSA JWTs.
            </span>
          </div>
        </div>

        <div className="qf-compat-card">
          <h2 className="qf-compat-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <Cpu size={15} strokeWidth={1.8} />
            <span>4. Hardware (TPM, YubiKey, PKCS#11), DB Schemas &amp; 32-bit time_t</span>
          </h2>
          <p className="qf-compat-sub">
            Local infrastructure breaks quietly during key rotation: OpenSSL &lt; 3.5 rejects ML-DSA/ML-KEM configs;
            YubiKey firmware &lt; 5.7 caps PIV RSA keys at 2048 bits; TPM 2.0 chips do not yet expose ML-DSA; Mbed TLS
            <code>MBEDTLS_SSL_IN_CONTENT_LEN 4096</code> truncates larger chains; <code>VARCHAR(512)</code> columns clip
            ML-DSA signatures; and 32-bit <code>time_t</code> / MySQL <code>TIMESTAMP</code> overflows on Jan 19, 2038.
          </p>
          <div className="repro-bar" style={{ marginTop: 4 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
              <Terminal size={13} strokeWidth={1.6} style={{ color: 'var(--ink-muted)', flexShrink: 0 }} />
              <code className="repro-cmd">npx quantafeed-pqc-scan</code>
            </div>
            <CopyButton text="npx quantafeed-pqc-scan" label="Copy CLI" className="btn btn-xs" />
          </div>
        </div>
      </section>

      <section className="qf-card-panel" style={{ padding: '18px 22px', display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <Database size={16} strokeWidth={1.8} style={{ color: 'var(--brand-coral)' }} />
          <span style={{ fontSize: 13.5, color: 'var(--ink-secondary)' }}>
            All hardware &amp; compatibility checks in QuantaFeed are <strong style={{ color: 'var(--ink-primary)' }}>non-blocking advisories</strong> — they warn before rollout without breaking CI gates.
          </span>
        </div>
        {onNavigatePath && (
          <div style={{ display: 'inline-flex', gap: 8, flexWrap: 'wrap' }}>
            <button type="button" className="qf-pill-btn sm" onClick={() => onNavigatePath('/tools/jwt-inspector')}>
              Check a JWT now →
            </button>
            <button type="button" className="qf-pill-btn sm" onClick={() => onNavigatePath('/guides/nsa-pp-26-4956-december-2026')}>
              <ShieldAlert size={12} strokeWidth={1.8} />
              <span>NSA PP-26-4956 Guide</span>
            </button>
          </div>
        )}
      </section>
    </article>
  );
}
