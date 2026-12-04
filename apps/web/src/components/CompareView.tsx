import { useEffect, useState, type FormEvent } from 'react';
import { ArrowLeftRight, ArrowRight, Columns2 } from 'lucide-react';
import type { CompareReport, ExposureReport } from '@quantafeed/core/browser';
import { fetchCompare } from '../lib/api';
import { useAudience } from '../lib/audience';
import {
  TOP_BENCHMARKS,
  computeQuantumScore,
  isPqcProtected,
  type QuantumScoreResult,
} from '../lib/verdict';
import { VerdictBadge } from './VerdictBadge';

interface CompareViewProps {
  initialLeft?: string;
  initialRight?: string;
  autoRun?: boolean;
  onOpenDomain: (domain: string) => void;
  onSyncUrl?: (left: string, right: string) => void;
}

const MATCHUPS: [string, string][] = [
  ['google.com', 'stripe.com'],
  ['cloudflare.com', 'github.com'],
  ['flipkart.com', 'google.com'],
  ['rbi.org.in', 'uidai.gov.in'],
];

const TONE_COLOR: Record<QuantumScoreResult['tone'], string> = {
  cnsa2: 'var(--status-cnsa2-fg)',
  hybrid: 'var(--status-hybrid-fg)',
  interim: 'var(--status-interim-fg)',
  exposed: 'var(--status-exposed-fg)',
  inconclusive: 'var(--status-inconclusive-fg)',
};

function countSafeEndpoints(r: ExposureReport): string {
  const all = [r.apex, ...r.subdomains];
  const safe = all.filter((e) => isPqcProtected(e.verdict)).length;
  return `${safe} / ${all.length}`;
}

function countSafeVendors(r: ExposureReport): string {
  const safe = r.saasVendors.filter((v) => isPqcProtected(v.verdict)).length;
  return `${safe} / ${r.saasVendors.length}`;
}

function scoreReport(r: ExposureReport): QuantumScoreResult {
  return computeQuantumScore(
    r.apex,
    r.subdomains,
    r.emailDns,
    r.saasVendors,
    r.localAudit ?? null,
  );
}

export function CompareView({
  initialLeft = 'flipkart.com',
  initialRight = 'google.com',
  autoRun = false,
  onOpenDomain,
  onSyncUrl,
}: CompareViewProps) {
  const { isSimple } = useAudience();
  const [domainA, setDomainA] = useState(initialLeft);
  const [domainB, setDomainB] = useState(initialRight);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CompareReport | null>(null);

  useEffect(() => {
    setDomainA(initialLeft);
    setDomainB(initialRight);
    if (autoRun && initialLeft && initialRight) {
      void runCompare(initialLeft, initialRight);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRun, initialLeft, initialRight]);

  const runCompare = async (a: string, b: string) => {
    const cleanA = a.trim();
    const cleanB = b.trim();
    if (!cleanA || !cleanB) return;
    setLoading(true);
    setError(null);
    onSyncUrl?.(cleanA, cleanB);
    try {
      const data = await fetchCompare(cleanA, cleanB);
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Comparison scan failed');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runCompare(domainA, domainB);
  };

  const handleSwap = () => {
    const nextA = domainB;
    const nextB = domainA;
    setDomainA(nextA);
    setDomainB(nextB);
    if (result) {
      void runCompare(nextA, nextB);
    }
  };

  const leftScore = result ? scoreReport(result.left) : null;
  const rightScore = result ? scoreReport(result.right) : null;
  const scoreDiff =
    leftScore && rightScore ? leftScore.score - rightScore.score : 0;

  return (
    <div className="report-wrap">
      <div className="report-meta-bar">
        <div className="report-domain-heading">
          <Columns2 size={20} strokeWidth={1.6} />
          <h2 style={{ fontSize: 20 }}>
            {isSimple
              ? 'Compare Two Websites Side-by-Side'
              : 'Head-to-Head Post-Quantum Benchmark'}
          </h2>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {MATCHUPS.map(([a, b]) => (
            <button
              key={`${a}-${b}`}
              type="button"
              className="preset-chip"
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
      </div>

      <div className="compare-controls-card">
        <form className="compare-controls" onSubmit={handleSubmit}>
          <input
            type="text"
            className="text-input mono"
            style={{ flex: 1, minWidth: 160 }}
            value={domainA}
            onChange={(e) => setDomainA(e.target.value)}
            placeholder="your-company.com"
            aria-label="First domain"
          />
          <button
            type="button"
            className="btn btn-xs"
            onClick={handleSwap}
            title="Swap websites"
            aria-label="Swap left and right domains"
          >
            <ArrowLeftRight size={13} strokeWidth={1.7} />
          </button>
          <input
            type="text"
            className="text-input mono"
            style={{ flex: 1, minWidth: 160 }}
            value={domainB}
            onChange={(e) => setDomainB(e.target.value)}
            placeholder="google.com"
            aria-label="Benchmark or second domain"
          />
          <button type="submit" className="btn btn-primary btn-sm" disabled={loading}>
            {loading ? (
              <>
                <span className="spinner" />
                <span>Comparing Live…</span>
              </>
            ) : (
              <span>Compare Live</span>
            )}
          </button>
        </form>

        <div className="compare-bench-row">
          <span className="compare-bench-label mono">
            {isSimple
              ? `Benchmark ${domainA || 'your site'} against a top site:`
              : `Quick peer benchmark for ${domainA || 'left target'}:`}
          </span>
          <div className="compare-bench-pills">
            {TOP_BENCHMARKS.map((bench) => (
              <button
                key={bench.domain}
                type="button"
                className="compare-bench-btn"
                disabled={loading}
                onClick={() => {
                  const leftTarget =
                    domainA.trim().toLowerCase() === bench.domain
                      ? 'flipkart.com'
                      : domainA.trim() || 'flipkart.com';
                  setDomainA(leftTarget);
                  setDomainB(bench.domain);
                  void runCompare(leftTarget, bench.domain);
                }}
              >
                <span className="mono">{bench.domain}</span>
                <span className="compare-bench-grade mono">
                  {bench.grade} · {bench.score}
                </span>
              </button>
            ))}
          </div>
        </div>
      </div>

      {error && (
        <div className="inline-error" role="alert">
          <span>{error}</span>
        </div>
      )}

      {loading && !result && (
        <div className="panel">
          <div
            className="empty-state"
            style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10 }}
          >
            <span className="spinner" />
            <span className="mono">
              Running parallel RFC 10024 TLS, subdomain, DNSSEC &amp; SaaS scans for {domainA} vs{' '}
              {domainB}…
            </span>
          </div>
        </div>
      )}

      {result && leftScore && rightScore && (
        <>
          {/* SCORED HEAD-TO-HEAD HERO SCOREBOARD */}
          <section className="compare-scoreboard" aria-label="Head-to-head quantum score summary">
            <div
              className={`compare-score-card${scoreDiff > 0 ? ' leader' : ''}`}
              data-tone={leftScore.tone}
            >
              <div className="compare-card-top">
                <div>
                  <div className="compare-card-domain mono">{result.left.domain}</div>
                  <div className="compare-card-cdn">
                    {result.left.cdnIllusion.cdnDetected ?? 'Direct / Origin'}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-xs"
                  onClick={() => onOpenDomain(result.left.domain)}
                >
                  <span>Full Report</span>
                  <ArrowRight size={11} />
                </button>
              </div>

              <div className="compare-score-readout">
                <span className="compare-grade-pill">{leftScore.grade}</span>
                <div>
                  <div className="compare-score-pts mono">
                    <strong>{leftScore.score}</strong> <span>/ 100</span>
                  </div>
                  <div className="compare-score-algo mono">
                    {result.left.apex.wire?.negotiatedGroup?.name ?? 'Unverified'}
                  </div>
                </div>
                <VerdictBadge verdict={result.left.overallVerdict} />
              </div>

              <div className="score-bar-track score-bar-lg">
                <div
                  className="score-bar-fill"
                  style={{ width: `${leftScore.score}%`, background: TONE_COLOR[leftScore.tone] }}
                />
              </div>
            </div>

            <div className="compare-delta-center">
              <div className="compare-delta-num mono">
                {scoreDiff === 0 ? 'Tie' : `+${Math.abs(scoreDiff)} pts`}
              </div>
              <div className="compare-delta-winner">
                {scoreDiff === 0
                  ? 'Matched quantum readiness'
                  : `${scoreDiff > 0 ? result.left.domain : result.right.domain} leads`}
              </div>
            </div>

            <div
              className={`compare-score-card${scoreDiff < 0 ? ' leader' : ''}`}
              data-tone={rightScore.tone}
            >
              <div className="compare-card-top">
                <div>
                  <div className="compare-card-domain mono">{result.right.domain}</div>
                  <div className="compare-card-cdn">
                    {result.right.cdnIllusion.cdnDetected ?? 'Direct / Origin'}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-xs"
                  onClick={() => onOpenDomain(result.right.domain)}
                >
                  <span>Full Report</span>
                  <ArrowRight size={11} />
                </button>
              </div>

              <div className="compare-score-readout">
                <span className="compare-grade-pill">{rightScore.grade}</span>
                <div>
                  <div className="compare-score-pts mono">
                    <strong>{rightScore.score}</strong> <span>/ 100</span>
                  </div>
                  <div className="compare-score-algo mono">
                    {result.right.apex.wire?.negotiatedGroup?.name ?? 'Unverified'}
                  </div>
                </div>
                <VerdictBadge verdict={result.right.overallVerdict} />
              </div>

              <div className="score-bar-track score-bar-lg">
                <div
                  className="score-bar-fill"
                  style={{ width: `${rightScore.score}%`, background: TONE_COLOR[rightScore.tone] }}
                />
              </div>
            </div>
          </section>

          {/* DETAILED SIDE-BY-SIDE METRIC MATRIX */}
          <div className="compare-grid">
            {/* Header Row */}
            <div className="compare-cell header-cell label-cell">METRIC</div>
            <div className="compare-cell header-cell mono">{result.left.domain}</div>
            <div className="compare-cell header-cell mono">{result.right.domain}</div>

            {/* 4 Transparent Score Factors */}
            {leftScore.factors.map((lf, idx) => {
              const rf = rightScore.factors[idx]!;
              const lPct = Math.round((lf.points / lf.maxPoints) * 100);
              const rPct = Math.round((rf.points / rf.maxPoints) * 100);
              const barColor = (pct: number) =>
                pct >= 85
                  ? 'var(--status-cnsa2-fg)'
                  : pct >= 55
                    ? 'var(--status-interim-fg)'
                    : 'var(--status-exposed-fg)';
              return (
                <div key={lf.label} className="compare-row-contents">
                  <div className="compare-cell label-cell">
                    {isSimple ? lf.simpleLabel : lf.label}
                  </div>
                  <div className="compare-cell">
                    <div className="compare-factor-head mono">
                      <strong>
                        {lf.points} / {lf.maxPoints}
                      </strong>
                      <span className="compare-factor-note">{lf.detail}</span>
                    </div>
                    <div className="score-bar-track" style={{ marginTop: 6 }}>
                      <div
                        className="score-bar-fill"
                        style={{ width: `${lPct}%`, background: barColor(lPct) }}
                      />
                    </div>
                  </div>
                  <div className="compare-cell">
                    <div className="compare-factor-head mono">
                      <strong>
                        {rf.points} / {rf.maxPoints}
                      </strong>
                      <span className="compare-factor-note">{rf.detail}</span>
                    </div>
                    <div className="score-bar-track" style={{ marginTop: 6 }}>
                      <div
                        className="score-bar-fill"
                        style={{ width: `${rPct}%`, background: barColor(rPct) }}
                      />
                    </div>
                  </div>
                </div>
              );
            })}

            {/* Front Door / Edge */}
            <div className="compare-cell label-cell">
              {isSimple ? 'Encryption Proof' : 'Edge Key Exchange'}
            </div>
            <div className="compare-cell">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <VerdictBadge verdict={result.left.cdnIllusion.edgeVerdict} />
                <span className="mono" style={{ fontSize: 12 }}>
                  {result.left.apex.wire?.negotiatedGroup
                    ? `${result.left.apex.wire.negotiatedGroup.hex} ${result.left.apex.wire.negotiatedGroup.name}`
                    : '—'}
                </span>
              </div>
              {result.left.cdnIllusion.cdnDetected && (
                <div style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 4 }}>
                  CDN: {result.left.cdnIllusion.cdnDetected}
                </div>
              )}
            </div>
            <div className="compare-cell">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <VerdictBadge verdict={result.right.cdnIllusion.edgeVerdict} />
                <span className="mono" style={{ fontSize: 12 }}>
                  {result.right.apex.wire?.negotiatedGroup
                    ? `${result.right.apex.wire.negotiatedGroup.hex} ${result.right.apex.wire.negotiatedGroup.name}`
                    : '—'}
                </span>
              </div>
              {result.right.cdnIllusion.cdnDetected && (
                <div style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 4 }}>
                  CDN: {result.right.cdnIllusion.cdnDetected}
                </div>
              )}
            </div>

            {/* CDN Illusion Gap */}
            <div className="compare-cell label-cell">
              {isSimple ? 'Homepage vs. Rest' : 'CDN Illusion Gap'}
            </div>
            <div className="compare-cell">
              <span className="meta-pill">
                {result.left.cdnIllusion.hasIllusion
                  ? isSimple
                    ? 'Gap found'
                    : 'GAP DETECTED'
                  : isSimple
                    ? 'Consistent'
                    : 'ALIGNED'}
              </span>
              <div style={{ fontSize: 12, color: 'var(--ink-secondary)', marginTop: 4 }}>
                {result.left.cdnIllusion.headline}
              </div>
            </div>
            <div className="compare-cell">
              <span className="meta-pill">
                {result.right.cdnIllusion.hasIllusion
                  ? isSimple
                    ? 'Gap found'
                    : 'GAP DETECTED'
                  : isSimple
                    ? 'Consistent'
                    : 'ALIGNED'}
              </span>
              <div style={{ fontSize: 12, color: 'var(--ink-secondary)', marginTop: 4 }}>
                {result.right.cdnIllusion.headline}
              </div>
            </div>

            {/* Subdomains PQC Ratio */}
            <div className="compare-cell label-cell">
              {isSimple ? 'Web Addresses Safe' : 'Endpoints PQC'}
            </div>
            <div className="compare-cell mono" style={{ fontWeight: 600 }}>
              {countSafeEndpoints(result.left)}{' '}
              <span style={{ fontWeight: 400, color: 'var(--ink-muted)' }}>
                ({result.left.cdnIllusion.exposedEndpoints} {isSimple ? 'older' : 'exposed'})
              </span>
            </div>
            <div className="compare-cell mono" style={{ fontWeight: 600 }}>
              {countSafeEndpoints(result.right)}{' '}
              <span style={{ fontWeight: 400, color: 'var(--ink-muted)' }}>
                ({result.right.cdnIllusion.exposedEndpoints} {isSimple ? 'older' : 'exposed'})
              </span>
            </div>

            {/* Email & DNSSEC */}
            <div className="compare-cell label-cell">
              {isSimple ? 'Email & Domain' : 'Email & DNSSEC'}
            </div>
            <div className="compare-cell">
              <VerdictBadge verdict={result.left.emailDns.verdict} />
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 4 }}>
                {isSimple
                  ? `Domain lock ${result.left.emailDns.dnssec.enabled ? 'on' : 'off'} · Private mail ${result.left.emailDns.mtaSts.mode ?? 'off'}`
                  : `DNSSEC ${result.left.emailDns.dnssec.enabled ? 'signed' : 'unsigned'} · MTA-STS ${result.left.emailDns.mtaSts.mode ?? 'missing'}`}
              </div>
            </div>
            <div className="compare-cell">
              <VerdictBadge verdict={result.right.emailDns.verdict} />
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 4 }}>
                {isSimple
                  ? `Domain lock ${result.right.emailDns.dnssec.enabled ? 'on' : 'off'} · Private mail ${result.right.emailDns.mtaSts.mode ?? 'off'}`
                  : `DNSSEC ${result.right.emailDns.dnssec.enabled ? 'signed' : 'unsigned'} · MTA-STS ${result.right.emailDns.mtaSts.mode ?? 'missing'}`}
              </div>
            </div>

            {/* SaaS Vendors */}
            <div className="compare-cell label-cell">
              {isSimple ? 'Connected Apps' : 'SaaS Vendors PQC'}
            </div>
            <div className="compare-cell mono" style={{ fontWeight: 600 }}>
              {countSafeVendors(result.left)}{' '}
              <span style={{ fontWeight: 400, color: 'var(--ink-muted)' }}>
                ({result.left.cdnIllusion.exposedVendors} 3P {isSimple ? 'older' : 'exposed'})
              </span>
            </div>
            <div className="compare-cell mono" style={{ fontWeight: 600 }}>
              {countSafeVendors(result.right)}{' '}
              <span style={{ fontWeight: 400, color: 'var(--ink-muted)' }}>
                ({result.right.cdnIllusion.exposedVendors} 3P {isSimple ? 'older' : 'exposed'})
              </span>
            </div>

            {/* Priority Fixes */}
            <div className="compare-cell label-cell">Priority Fixes</div>
            <div className="compare-cell mono">{result.left.priorityRemediations.length}</div>
            <div className="compare-cell mono">{result.right.priorityRemediations.length}</div>
          </div>
        </>
      )}
    </div>
  );
}
