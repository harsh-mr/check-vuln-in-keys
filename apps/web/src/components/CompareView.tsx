import { useEffect, useState, type FormEvent } from 'react';
import { ArrowRight } from 'lucide-react';
import type { CompareReport, ExposureReport } from '@quantafeed/core/browser';
import { fetchCompare, fetchDemoReport } from '../lib/api';
import { useAudience } from '../lib/audience';
import { computeQuantumScore, type QuantumScoreResult } from '../lib/verdict';
import { buildScanModel, gradeToneFromScore, verdictToTone } from '../lib/scan-model';

interface CompareViewProps {
  initialLeft?: string;
  initialRight?: string;
  autoRun?: boolean;
  onOpenDomain: (domain: string) => void;
  onSyncUrl?: (left: string, right: string) => void;
}

const MATCHUPS: [string, string][] = [
  ['acme.example', 'cloudflare.com'],
  ['google.com', 'stripe.com'],
  ['cloudflare.com', 'github.com'],
];

function scoreReport(r: ExposureReport): QuantumScoreResult {
  return computeQuantumScore(
    r.apex,
    r.subdomains,
    r.emailDns,
    r.saasVendors,
    r.localAudit ?? null,
  );
}

function summarizeDkim(r: ExposureReport, isSimple: boolean): { text: string; tone: 'good' | 'warn' | 'bad' | 'unknown' } {
  const keys = r.emailDns.dkim;
  if (keys.length === 0) return { text: isSimple ? 'None found' : 'none', tone: 'unknown' };
  const worst = keys.find((k) => k.verdict === 'PP_26_4956_EXPOSED') ?? keys[0]!;
  const tone = verdictToTone(worst.verdict);
  if (isSimple) {
    return {
      text: tone === 'bad' ? 'Weak key' : tone === 'warn' ? 'Interim key' : 'Strong key',
      tone,
    };
  }
  const desc = worst.keyBits ? `${worst.keyType}-${worst.keyBits}` : worst.keyType;
  return {
    text: tone === 'warn' ? `${desc} (stopgap)` : desc,
    tone,
  };
}

function summarizeDnssec(r: ExposureReport, isSimple: boolean): { text: string; tone: 'good' | 'warn' | 'bad' | 'unknown' } {
  if (!r.emailDns.dnssec.enabled) {
    return { text: isSimple ? 'Turned off' : 'unsigned', tone: 'bad' };
  }
  const tone = verdictToTone(r.emailDns.dnssec.verdict);
  if (isSimple) {
    return { text: tone === 'good' ? 'Protected' : 'Older lock', tone };
  }
  const alg = r.emailDns.dnssec.algorithms[0]?.name?.replace(/^ECDSA Curve /, 'ECDSA ') ?? 'Signed';
  return { text: alg, tone };
}

export function CompareView({
  initialLeft = 'acme.example',
  initialRight = 'cloudflare.com',
  autoRun = true,
  onOpenDomain,
  onSyncUrl,
}: CompareViewProps) {
  const { isSimple } = useAudience();
  const [domainA, setDomainA] = useState(initialLeft);
  const [domainB, setDomainB] = useState(initialRight);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CompareReport | null>(null);

  const runCompare = async (a: string, b: string) => {
    const cleanA = a.trim().toLowerCase();
    const cleanB = b.trim().toLowerCase();
    if (!cleanA || !cleanB) return;
    setLoading(true);
    setError(null);
    onSyncUrl?.(cleanA, cleanB);
    try {
      // Instant built-in sample matchup when comparing acme.example vs cloudflare.com
      if (
        (cleanA === 'acme.example' && cleanB === 'cloudflare.com') ||
        (cleanA === 'cloudflare.com' && cleanB === 'acme.example')
      ) {
        const [acme, cf] = await Promise.all([
          fetchDemoReport('acme'),
          fetchDemoReport('cloudflare'),
        ]);
        const left = cleanA === 'acme.example' ? acme : cf;
        const right = cleanA === 'acme.example' ? cf : acme;
        setResult({ left, right, comparedAt: new Date().toISOString() });
      } else {
        const data = await fetchCompare(cleanA, cleanB);
        setResult(data);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Comparison scan failed');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setDomainA(initialLeft);
    setDomainB(initialRight);
    if (autoRun && initialLeft && initialRight) {
      void runCompare(initialLeft, initialRight);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRun, initialLeft, initialRight]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runCompare(domainA, domainB);
  };

  const leftScore = result ? scoreReport(result.left) : null;
  const rightScore = result ? scoreReport(result.right) : null;

  const leftModel = result
    ? buildScanModel({
        domain: result.left.domain,
        apex: result.left.apex,
        subdomains: result.left.subdomains,
        emailDns: result.left.emailDns,
        saasVendors: result.left.saasVendors,
        identity: result.left.identity,
        localAudit: result.left.localAudit ?? null,
      })
    : null;
  const rightModel = result
    ? buildScanModel({
        domain: result.right.domain,
        apex: result.right.apex,
        subdomains: result.right.subdomains,
        emailDns: result.right.emailDns,
        saasVendors: result.right.saasVendors,
        identity: result.right.identity,
        localAudit: result.right.localAudit ?? null,
      })
    : null;

  const leftTone = leftScore ? gradeToneFromScore(leftScore.score) : 'warn';
  const rightTone = rightScore ? gradeToneFromScore(rightScore.score) : 'good';

  const leftDkim = result ? summarizeDkim(result.left, isSimple) : null;
  const rightDkim = result ? summarizeDkim(result.right, isSimple) : null;
  const leftDnssec = result ? summarizeDnssec(result.left, isSimple) : null;
  const rightDnssec = result ? summarizeDnssec(result.right, isSimple) : null;

  return (
    <div className="area-page-stack">
      {/* Header + Inline Compare Controls */}
      <div className="page-header-row">
        <div>
          <h1 className="page-h1">Compare</h1>
          <p className="page-sub">
            {isSimple
              ? 'See how two websites stack up side by side.'
              : 'Head-to-head quantum exposure across website, email, and connected apps.'}
          </p>
        </div>

        <form className="compare-inline-form no-print" onSubmit={handleSubmit}>
          <input
            type="text"
            className="compare-domain-input mono"
            value={domainA}
            onChange={(e) => setDomainA(e.target.value)}
            placeholder="acme.example"
            aria-label="First domain"
          />
          <span className="compare-vs-label">vs</span>
          <input
            type="text"
            className="compare-domain-input mono"
            value={domainB}
            onChange={(e) => setDomainB(e.target.value)}
            placeholder="cloudflare.com"
            aria-label="Second domain"
          />
          <button type="submit" className="omni-scan-btn compact" disabled={loading}>
            {loading ? '…' : 'Compare'}
          </button>
        </form>
      </div>

      {/* Quick Preset Matchups */}
      <div className="omni-presets no-print" style={{ marginTop: -8 }}>
        {MATCHUPS.map(([a, b]) => (
          <button
            key={`${a}-${b}`}
            type="button"
            className="omni-preset-pill mono"
            onClick={() => {
              setDomainA(a);
              setDomainB(b);
              void runCompare(a, b);
            }}
          >
            {a} vs {b}
          </button>
        ))}
      </div>

      {error && (
        <div className="inline-error" role="alert">
          <span>{error}</span>
        </div>
      )}

      {loading && !result && (
        <div className="qf-card-panel">
          <div className="clean-empty-state">
            <span className="spinner" />
            <span className="mono">
              Comparing {domainA} vs {domainB}…
            </span>
          </div>
        </div>
      )}

      {result && leftScore && rightScore && leftModel && rightModel && (
        <>
          {/* 1. BIG SCOREBOARD SPLIT CARD (Matches Compare.png) */}
          <section className="compare-hero-card" aria-label="Score comparison">
            <div className="compare-hero-half">
              <div className="compare-hero-top">
                <span className="compare-hero-domain mono">{result.left.domain}</span>
                <button
                  type="button"
                  className="qf-link-btn subtle no-print"
                  onClick={() => onOpenDomain(result.left.domain)}
                >
                  <span>Report</span>
                  <ArrowRight size={12} />
                </button>
              </div>
              <div className="compare-hero-score-row tabular">
                <span className={`compare-hero-grade tone-${leftTone}`}>{leftScore.grade}</span>
                <span className="compare-hero-pts mono">
                  <strong>{leftScore.score}</strong> / 100
                </span>
              </div>
              <div className="compare-hero-bar-track" aria-hidden="true">
                <div
                  className={`compare-hero-bar-fill is-${leftTone}`}
                  style={{ width: `${leftScore.score}%` }}
                />
              </div>
            </div>

            <div className="compare-hero-half">
              <div className="compare-hero-top">
                <span className="compare-hero-domain mono">{result.right.domain}</span>
                <button
                  type="button"
                  className="qf-link-btn subtle no-print"
                  onClick={() => onOpenDomain(result.right.domain)}
                >
                  <span>Report</span>
                  <ArrowRight size={12} />
                </button>
              </div>
              <div className="compare-hero-score-row tabular">
                <span className={`compare-hero-grade tone-${rightTone}`}>{rightScore.grade}</span>
                <span className="compare-hero-pts mono">
                  <strong>{rightScore.score}</strong> / 100
                </span>
              </div>
              <div className="compare-hero-bar-track" aria-hidden="true">
                <div
                  className={`compare-hero-bar-fill is-${rightTone}`}
                  style={{ width: `${rightScore.score}%` }}
                />
              </div>
            </div>
          </section>

          {/* 2. DIVERGING BUTTERFLY CHART: EXPOSED BY AREA (Matches Compare.png) */}
          <section className="qf-card-panel butterfly-card" aria-label="Exposed by area">
            <div className="area-summary-head">
              <h2 className="area-summary-title">
                {isSimple ? 'Needs upgrade, by area' : 'Exposed, by area'}
              </h2>
              <p className="area-summary-sub">Shorter is better.</p>
            </div>

            <div className="butterfly-grid">
              <div className="butterfly-col-head left mono">{result.left.domain}</div>
              <div className="butterfly-col-head center" />
              <div className="butterfly-col-head right mono">{result.right.domain}</div>

              {(
                [
                  ['Website', leftModel.areaStats.website.pct, rightModel.areaStats.website.pct],
                  ['Email', leftModel.areaStats.email.pct, rightModel.areaStats.email.pct],
                  ['Apps', leftModel.areaStats.apps.pct, rightModel.areaStats.apps.pct],
                ] as const
              ).map(([label, lPct, rPct]) => (
                <div key={label} className="butterfly-row-contents">
                  <div className="butterfly-side left">
                    <span className="butterfly-pct mono tabular">{lPct}%</span>
                    <div className="butterfly-track left">
                      {lPct === 0 ? (
                        <span className="butterfly-zero-tick" />
                      ) : (
                        <span
                          className="butterfly-bar is-bad"
                          style={{ width: `${Math.max(4, lPct)}%` }}
                        />
                      )}
                    </div>
                  </div>
                  <div className="butterfly-label">{label}</div>
                  <div className="butterfly-side right">
                    <div className="butterfly-track right">
                      {rPct === 0 ? (
                        <span className="butterfly-zero-tick" />
                      ) : (
                        <span
                          className="butterfly-bar is-bad"
                          style={{ width: `${Math.max(4, rPct)}%` }}
                        />
                      )}
                    </div>
                    <span className="butterfly-pct mono tabular">{rPct}%</span>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* 3. CLEAN 4-ROW COMPARISON MATRIX (Matches Compare.png) */}
          <section className="qf-table-card" aria-label="Detailed comparison">
            <div className="table-scroll">
              <table className="qf-clean-table compare-spec-table">
                <tbody>
                  <tr>
                    <td className="cell-muted">
                      {isSimple ? 'Homepage protection' : 'Homepage key exchange'}
                    </td>
                    <td>
                      <span
                        className={`cell-algo tone-${verdictToTone(result.left.apex.verdict)}${isSimple ? '' : ' mono'}`}
                      >
                        {isSimple
                          ? verdictToTone(result.left.apex.verdict) === 'good'
                            ? 'Quantum-safe'
                            : 'Older lock'
                          : result.left.apex.wire?.negotiatedGroup?.name ?? 'Unverified'}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`cell-algo tone-${verdictToTone(result.right.apex.verdict)}${isSimple ? '' : ' mono'}`}
                      >
                        {isSimple
                          ? verdictToTone(result.right.apex.verdict) === 'good'
                            ? 'Quantum-safe'
                            : 'Older lock'
                          : result.right.apex.wire?.negotiatedGroup?.name ?? 'Unverified'}
                      </span>
                    </td>
                  </tr>

                  <tr>
                    <td className="cell-muted">
                      {isSimple ? 'Pages needing upgrade' : 'Addresses exposed'}
                    </td>
                    <td>
                      <span
                        className={`cell-algo mono tone-${leftModel.areaStats.website.exposed > 0 ? 'bad' : 'good'}`}
                      >
                        {leftModel.areaStats.website.exposed} of {leftModel.areaStats.website.total}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`cell-algo mono tone-${rightModel.areaStats.website.exposed > 0 ? 'bad' : 'good'}`}
                      >
                        {rightModel.areaStats.website.exposed} of {rightModel.areaStats.website.total}
                      </span>
                    </td>
                  </tr>

                  <tr>
                    <td className="cell-muted">
                      {isSimple ? 'Email signing key' : 'DKIM key'}
                    </td>
                    <td>
                      <span className={`cell-algo tone-${leftDkim?.tone ?? 'unknown'}${isSimple ? '' : ' mono'}`}>
                        {leftDkim?.text}
                      </span>
                    </td>
                    <td>
                      <span className={`cell-algo tone-${rightDkim?.tone ?? 'unknown'}${isSimple ? '' : ' mono'}`}>
                        {rightDkim?.text}
                      </span>
                    </td>
                  </tr>

                  <tr>
                    <td className="cell-muted">
                      {isSimple ? 'Domain lookup lock' : 'DNSSEC'}
                    </td>
                    <td>
                      <span className={`cell-algo tone-${leftDnssec?.tone ?? 'unknown'}${isSimple ? '' : ' mono'}`}>
                        {leftDnssec?.text}
                      </span>
                    </td>
                    <td>
                      <span className={`cell-algo tone-${rightDnssec?.tone ?? 'unknown'}${isSimple ? '' : ' mono'}`}>
                        {rightDnssec?.text}
                      </span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
