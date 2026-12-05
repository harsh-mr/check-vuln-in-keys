import { ArrowRight, Check, Minus, ShieldCheck } from 'lucide-react';

interface ScannerCompareViewProps {
  onScanDomain: (domain: string) => void;
  onNavigatePath: (path: string) => void;
}

interface CompareRow {
  tool: string;
  highlight?: boolean;
  tlsMlKem: string;
  subdomains: string;
  sshAndJwks: string;
  emailDns: string;
  cbomCli: string;
  openSource: boolean;
  signupFree: boolean;
}

const ROWS: readonly CompareRow[] = [
  {
    tool: 'QuantaFeed',
    highlight: true,
    tlsMlKem: 'Raw TLS 1.3 wire (MLKEM1024 + X25519MLKEM768)',
    subdomains: 'Yes (CT logs + api/auth/mail CDN Illusion diff)',
    sshAndJwks: 'Yes (SSH KEXINIT + OIDC/JWKS + ~/.ssh)',
    emailDns: 'DNSSEC, MTA-STS, DANE, DKIM bits',
    cbomCli: 'CycloneDX 1.6 CBOM + npx CLI + CI gate',
    openSource: true,
    signupFree: true,
  },
  {
    tool: 'Qualys SSL Labs',
    tlsMlKem: 'Deep classical SSL/TLS cipher grading',
    subdomains: 'Single host only',
    sshAndJwks: 'No',
    emailDns: 'No',
    cbomCli: 'No',
    openSource: false,
    signupFree: true,
  },
  {
    tool: 'SecurityHeaders',
    tlsMlKem: 'HTTP security headers only (no TLS KEX)',
    subdomains: 'Single host only',
    sshAndJwks: 'No',
    emailDns: 'No',
    cbomCli: 'No',
    openSource: false,
    signupFree: true,
  },
  {
    tool: 'Ciphersound',
    tlsMlKem: 'TLS 1.3 ML-KEM + CNSA 2.0 / NCSC scoring',
    subdomains: 'Free account (up to 5 domains)',
    sshAndJwks: 'No (TLS-only today)',
    emailDns: 'No',
    cbomCli: 'Internal CLI (requires signup)',
    openSource: false,
    signupFree: true,
  },
  {
    tool: 'DigiCert PQC Checker',
    tlsMlKem: 'Single-host TLS PQC check',
    subdomains: 'No',
    sshAndJwks: 'No',
    emailDns: 'No',
    cbomCli: 'No',
    openSource: false,
    signupFree: true,
  },
  {
    tool: 'QuReady',
    tlsMlKem: 'Single-host OpenSSL PQC check',
    subdomains: 'No',
    sshAndJwks: 'No',
    emailDns: 'No',
    cbomCli: 'No',
    openSource: false,
    signupFree: true,
  },
  {
    tool: 'QRAMM TLS Analyzer',
    tlsMlKem: 'CLI TLS PQC + CNSA 2.0 presets',
    subdomains: 'Manual target list',
    sshAndJwks: 'No',
    emailDns: 'No',
    cbomCli: 'CycloneDX CBOM (CLI)',
    openSource: true,
    signupFree: true,
  },
];

export function ScannerCompareView({
  onScanDomain,
  onNavigatePath,
}: ScannerCompareViewProps) {
  return (
    <div className="area-page-stack seo-landing-stack">
      <div className="page-header-row">
        <div>
          <div className="seo-eyebrow mono">
            <ShieldCheck size={13} strokeWidth={1.8} />
            <span>2026 TECHNICAL COMPARISON · UPDATED DEC 4, 2026</span>
          </div>
          <h1 className="page-h1">Best Free Post-Quantum (PQC) &amp; TLS Scanners Compared (2026)</h1>
          <p className="page-sub">
            Single-URL checkers give a false green badge whenever a CDN upgrades your homepage while api.*, auth.*, mail.*, SSH, and OIDC/JWKS stay on 256-bit ECC.
          </p>
        </div>
      </div>

      <section className="qf-table-card" aria-label="PQC Scanner Feature Comparison Matrix">
        <div className="table-scroll">
          <table className="qf-clean-table">
            <thead>
              <tr>
                <th>Scanner</th>
                <th>TLS 1.3 ML-KEM</th>
                <th>Subdomains / CDN Illusion</th>
                <th>SSH &amp; OIDC/JWKS</th>
                <th>Email &amp; DNS</th>
                <th>CBOM &amp; CLI</th>
                <th>Open Source</th>
              </tr>
            </thead>
            <tbody>
              {ROWS.map((r) => (
                <tr key={r.tool} className={r.highlight ? 'seo-highlight-row' : undefined}>
                  <td className="cell-strong">{r.tool}</td>
                  <td>{r.tlsMlKem}</td>
                  <td>{r.subdomains}</td>
                  <td>{r.sshAndJwks}</td>
                  <td>{r.emailDns}</td>
                  <td>{r.cbomCli}</td>
                  <td>
                    {r.openSource ? (
                      <span className="tone-good" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <Check size={13} strokeWidth={2.2} /> Yes
                      </span>
                    ) : (
                      <span className="cell-muted" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <Minus size={13} /> No
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="qf-card-panel">
        <h2 className="seo-section-h2">See the difference live in 30 seconds</h2>
        <p className="page-sub" style={{ marginBottom: 14 }}>
          Compare a real live audit or inspect our December 2026 50-domain CDN Illusion dataset.
        </p>
        <div className="seo-form-actions">
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => onScanDomain('stripe.com')}
          >
            <span>Live Scan stripe.com</span>
            <ArrowRight size={14} strokeWidth={2} />
          </button>
          <a
            href="/reports/state-of-the-cdn-illusion-2026"
            className="qf-pill-btn sm"
            onClick={(e) => {
              e.preventDefault();
              onNavigatePath('/reports/state-of-the-cdn-illusion-2026');
            }}
          >
            Read State of the CDN Illusion (Dec 2026)
          </a>
          <a
            href="/tools/ssl-tls-checker"
            className="qf-pill-btn sm"
            onClick={(e) => {
              e.preventDefault();
              onNavigatePath('/tools/ssl-tls-checker');
            }}
          >
            Open Free SSL / PQC Checker
          </a>
        </div>
      </section>
    </div>
  );
}
