import { useState } from 'react';
import { ArrowRight, Check, ChevronDown, ChevronRight, Copy } from 'lucide-react';
import { useAudience } from '../lib/audience';
import { copyToClipboard } from '../lib/exporters';

interface SampleSurfaceRow {
  id: string;
  host: string;
  simpleLabel: string;
  techRole: string;
  tone: 'good' | 'bad';
  segments: number;
  simpleExplain: string;
  simpleFix: string;
  techExplain: string;
  techFix: string;
}

/**
 * Matches the real offline demo fixture (`acme.example`, score 55/100, Grade C):
 * 2 quantum-safe edge hosts (acme.example, www) and 4 exposed services behind them
 * (api, auth, vpn, mail) so the home sample figure agrees 100% with the full report.
 */
const SAMPLE_ROWS: readonly SampleSurfaceRow[] = [
  {
    id: 'apex',
    host: 'acme.example',
    simpleLabel: 'Main website',
    techRole: 'Edge',
    tone: 'good',
    segments: 5,
    simpleExplain: 'Upgraded automatically by your website provider.',
    simpleFix: 'No action needed here.',
    techExplain: 'TLS 1.3 · X25519MLKEM768 (0x11ec) negotiated at Cloudflare edge.',
    techFix: 'RFC 10024 hybrid ML-KEM active on apex.',
  },
  {
    id: 'www',
    host: 'www',
    simpleLabel: 'Web pages',
    techRole: 'Edge',
    tone: 'good',
    segments: 5,
    simpleExplain: 'Protected by the same automatic upgrade as your homepage.',
    simpleFix: 'No action needed.',
    techExplain: 'TLS 1.3 · X25519MLKEM768 (0x11ec) via CDN proxy.',
    techFix: 'Compliant with RFC 10024.',
  },
  {
    id: 'api',
    host: 'api',
    simpleLabel: 'Customer app',
    techRole: 'Origin',
    tone: 'bad',
    segments: 2,
    simpleExplain: 'Customer data behind your app still uses an older lock.',
    simpleFix: 'Turn on modern locks in your cloud settings — zero downtime.',
    techExplain: 'TLS 1.3 · X25519 classical only (AWS ALB legacy policy, NSA PP-26-4956 flagged).',
    techFix: 'Attach ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 on HTTPS listener.',
  },
  {
    id: 'auth',
    host: 'auth',
    simpleLabel: 'Login page',
    techRole: 'Auth',
    tone: 'bad',
    segments: 2,
    simpleExplain: 'Account sign-ins still run on older encryption.',
    simpleFix: '1-line web server update — works with every browser.',
    techExplain: 'TLS 1.3 · secp256r1 only (Nginx 1.24 / OpenSSL 3.0, NSA PP-26-4956 flagged).',
    techFix: 'Upgrade to Nginx 1.27.3+ / OpenSSL 3.5+ and set ssl_ecdh_curve X25519MLKEM768:X25519.',
  },
  {
    id: 'vpn',
    host: 'vpn',
    simpleLabel: 'Team access',
    techRole: 'VPN',
    tone: 'bad',
    segments: 2,
    simpleExplain: 'Remote team access relies on an older lock.',
    simpleFix: 'Add a backup key or schedule a gateway update.',
    techExplain: 'Classical Curve25519 / legacy TLS without PresharedKey or ML-KEM.',
    techFix: 'Add 256-bit PresharedKey on WireGuard peers or front gateway with hybrid ML-KEM.',
  },
  {
    id: 'mail',
    host: 'mail',
    simpleLabel: 'Company email',
    techRole: 'Mail',
    tone: 'bad',
    segments: 2,
    simpleExplain: 'Email uses an older signing key and loose delivery rules.',
    simpleFix: 'Rotate your email key and enable private delivery rules.',
    techExplain: 'STARTTLS P-256 · Weak RSA-1024 DKIM selector "s1" · Missing MTA-STS enforce.',
    techFix: 'Rotate DKIM to 2048-bit+ and publish an enforcing _mta-sts policy.',
  },
];

const SAMPLE_AI_PROMPT = `Audit and upgrade our domain's post-quantum encryption (zero downtime, keeping classical fallback for older browsers):
1. api.acme.example (AWS ALB): Switch HTTPS listener to ELBSecurityPolicy-TLS13-1-2-PQ-2025-09.
2. auth.acme.example (Nginx): Upgrade to OpenSSL 3.5+ / Nginx 1.27.3+ and set ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1.
3. vpn.acme.example: Add a 256-bit PresharedKey to WireGuard [Peer] configs.
4. mail.acme.example: Rotate DKIM to 2048-bit+ and publish an enforcing MTA-STS policy.
Verify each host with: npx quantafeed-pqc-scan`;

interface HomeDoorExampleProps {
  onOpenDemo?: () => void;
}

export function HomeDoorExample({ onOpenDemo }: HomeDoorExampleProps) {
  const { isSimple } = useAudience();
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedPrompt, setCopiedPrompt] = useState(false);

  const score = 55;
  const radius = 45;
  const circumference = 2 * Math.PI * radius;
  const dashLength = (score / 100) * circumference;

  const handleCopyPrompt = async () => {
    const ok = await copyToClipboard(SAMPLE_AI_PROMPT);
    if (ok) {
      setCopiedPrompt(true);
      window.setTimeout(() => setCopiedPrompt(false), 1800);
    }
  };

  return (
    <section className="home-figure-card" aria-label="Interactive sample company score">
      <div className="figure-header">
        <div className="figure-ring-wrap" aria-label="Sample score 55 out of 100, Grade C">
          <svg width="108" height="108" viewBox="0 0 108 108" aria-hidden="true">
            <circle
              cx="54"
              cy="54"
              r={radius}
              fill="none"
              stroke="var(--border-strong)"
              strokeWidth="8"
            />
            <circle
              cx="54"
              cy="54"
              r={radius}
              fill="none"
              stroke="var(--status-interim-fg)"
              strokeWidth="8"
              strokeLinecap="butt"
              strokeDasharray={`${dashLength.toFixed(1)} ${circumference.toFixed(1)}`}
              transform="rotate(-90 54 54)"
              className="figure-ring-arc"
            />
          </svg>
          <div className="figure-ring-center">
            <span className="figure-ring-score tabular">{score}</span>
            <span className="figure-ring-max">/ 100</span>
          </div>
        </div>

        <div className="figure-summary">
          <div className="figure-title-row">
            <div className="figure-title-left">
              <span className="figure-domain">acme.example</span>
              <span className="figure-grade-badge">Grade C</span>
              <span className="figure-sample-tag">
                {isSimple ? 'Sample' : 'Demo'}
              </span>
            </div>
            {onOpenDemo && (
              <button
                type="button"
                className="figure-open-link"
                onClick={onOpenDemo}
              >
                <span>{isSimple ? 'Full report' : 'Inspect demo'}</span>
                <ArrowRight size={12} strokeWidth={1.8} />
              </button>
            )}
          </div>

          <div
            className="figure-dist-bar"
            role="img"
            aria-label="2 safe, 4 need upgrade"
          >
            <span className="dist-seg dist-good" style={{ width: '33.4%' }} />
            <span className="dist-seg dist-bad" style={{ width: '66.6%' }} />
          </div>

          <div className="figure-counts">
            <span className="count-good">{isSimple ? '2 safe' : '2 PQC'}</span>
            <span className="count-bad">{isSimple ? '4 need upgrade' : '4 exposed'}</span>
          </div>
        </div>
      </div>

      <div className="figure-rows" role="list">
        {SAMPLE_ROWS.map((row) => {
          const open = expandedId === row.id;
          return (
            <div key={row.id} className={`figure-row-wrap${open ? ' open' : ''}`} role="listitem">
              <button
                type="button"
                className="figure-row"
                aria-expanded={open}
                onClick={() => setExpandedId((cur) => (cur === row.id ? null : row.id))}
              >
                <span className="figure-row-host">
                  {isSimple ? row.simpleLabel : row.host}
                </span>
                <span className="figure-row-right">
                  <span className="figure-dot" data-tone={row.tone} aria-hidden="true" />
                  <span className="figure-strength" aria-hidden="true">
                    {[1, 2, 3, 4, 5].map((n) => (
                      <span
                        key={n}
                        className={`strength-seg${n <= row.segments ? ' filled' : ''}`}
                        data-tone={row.tone}
                      />
                    ))}
                  </span>
                  <span
                    className={`figure-role-pill${isSimple ? ` status-${row.tone}` : ''}`}
                  >
                    {isSimple
                      ? row.tone === 'good'
                        ? 'Safe'
                        : 'Upgrade'
                      : row.techRole}
                  </span>
                  <span className="figure-caret" aria-hidden="true">
                    {open ? (
                      <ChevronDown size={14} strokeWidth={1.75} />
                    ) : (
                      <ChevronRight size={14} strokeWidth={1.75} />
                    )}
                  </span>
                </span>
              </button>

              {open && (
                <div className="figure-row-detail">
                  <p className="figure-detail-explain">
                    {isSimple ? row.simpleExplain : row.techExplain}
                  </p>
                  <p className="figure-detail-fix">
                    <strong>{isSimple ? 'Fix:' : 'Action:'}</strong>{' '}
                    {isSimple ? row.simpleFix : row.techFix}
                  </p>
                </div>
              )}
            </div>
          );
        })}
      </div>

      <button
        type="button"
        className="figure-cta-bar"
        onClick={() => void handleCopyPrompt()}
      >
        {copiedPrompt ? <Check size={14} strokeWidth={2} /> : <Copy size={14} strokeWidth={1.7} />}
        <span>
          {copiedPrompt
            ? isSimple
              ? 'Copied fix instructions for AI'
              : 'AI Fix Prompt copied'
            : 'Copy AI Fix Prompt'}
        </span>
      </button>
    </section>
  );
}
