import { useEffect, useState, type FormEvent } from 'react';
import { ArrowRight, Columns2 } from 'lucide-react';
import type { CompareReport, ExposureReport } from '@quantafeed/core/browser';
import { fetchCompare } from '../lib/api';
import { isPqcProtected } from '../lib/verdict';
import { VerdictBadge } from './VerdictBadge';

interface CompareViewProps {
  initialLeft?: string;
  initialRight?: string;
  autoRun?: boolean;
  onOpenDomain: (domain: string) => void;
}

const MATCHUPS: [string, string][] = [
  ['cloudflare.com', 'github.com'],
  ['stripe.com', 'nist.gov'],
  ['vercel.com', 'openai.com'],
];

function countSafeEndpoints(r: ExposureReport): string {
  const all = [r.apex, ...r.subdomains];
  const safe = all.filter((e) => isPqcProtected(e.verdict)).length;
  return `${safe} / ${all.length}`;
}

function countSafeVendors(r: ExposureReport): string {
  const safe = r.saasVendors.filter((v) => isPqcProtected(v.verdict)).length;
  return `${safe} / ${r.saasVendors.length}`;
}

export function CompareView({
  initialLeft = 'cloudflare.com',
  initialRight = 'github.com',
  autoRun = false,
  onOpenDomain,
}: CompareViewProps) {
  const [domainA, setDomainA] = useState(initialLeft);
  const [domainB, setDomainB] = useState(initialRight);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CompareReport | null>(null);

  useEffect(() => {
    if (autoRun && initialLeft && initialRight) {
      void runCompare(initialLeft, initialRight);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRun, initialLeft, initialRight]);

  const runCompare = async (a: string, b: string) => {
    if (!a.trim() || !b.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchCompare(a, b);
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

  return (
    <div className="report-wrap">
      <div className="report-meta-bar">
        <div className="report-domain-heading">
          <Columns2 size={20} strokeWidth={1.6} />
          <h2 style={{ fontSize: 20 }}>Head-to-Head Post-Quantum Comparison</h2>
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

      <form className="compare-controls" onSubmit={handleSubmit}>
        <input
          type="text"
          className="text-input mono"
          style={{ flex: 1, minWidth: 180 }}
          value={domainA}
          onChange={(e) => setDomainA(e.target.value)}
          placeholder="cloudflare.com"
          aria-label="First domain"
        />
        <span className="compare-vs-label">VS</span>
        <input
          type="text"
          className="text-input mono"
          style={{ flex: 1, minWidth: 180 }}
          value={domainB}
          onChange={(e) => setDomainB(e.target.value)}
          placeholder="github.com"
          aria-label="Second domain"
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

      {error && (
        <div className="inline-error" role="alert">
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="compare-grid">
          {/* Header Row */}
          <div className="compare-cell header-cell label-cell">METRIC</div>
          <div className="compare-cell header-cell" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <span className="mono" style={{ fontSize: 15 }}>{result.left.domain}</span>
            <button
              type="button"
              className="btn btn-xs"
              onClick={() => onOpenDomain(result.left.domain)}
            >
              <span>Full Report</span>
              <ArrowRight size={11} />
            </button>
          </div>
          <div className="compare-cell header-cell" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <span className="mono" style={{ fontSize: 15 }}>{result.right.domain}</span>
            <button
              type="button"
              className="btn btn-xs"
              onClick={() => onOpenDomain(result.right.domain)}
            >
              <span>Full Report</span>
              <ArrowRight size={11} />
            </button>
          </div>

          {/* Overall Surface Verdict */}
          <div className="compare-cell label-cell">Full Surface</div>
          <div className="compare-cell">
            <VerdictBadge verdict={result.left.overallVerdict} size="lg" />
          </div>
          <div className="compare-cell">
            <VerdictBadge verdict={result.right.overallVerdict} size="lg" />
          </div>

          {/* Front Door / Edge */}
          <div className="compare-cell label-cell">Edge / Front Door</div>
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
          <div className="compare-cell label-cell">CDN Illusion Gap</div>
          <div className="compare-cell">
            <span className="meta-pill">
              {result.left.cdnIllusion.hasIllusion ? 'GAP DETECTED' : 'NO GAP'}
            </span>
            <div style={{ fontSize: 12, color: 'var(--ink-secondary)', marginTop: 4 }}>
              {result.left.cdnIllusion.headline}
            </div>
          </div>
          <div className="compare-cell">
            <span className="meta-pill">
              {result.right.cdnIllusion.hasIllusion ? 'GAP DETECTED' : 'NO GAP'}
            </span>
            <div style={{ fontSize: 12, color: 'var(--ink-secondary)', marginTop: 4 }}>
              {result.right.cdnIllusion.headline}
            </div>
          </div>

          {/* Subdomains PQC Ratio */}
          <div className="compare-cell label-cell">Endpoints PQC</div>
          <div className="compare-cell mono" style={{ fontWeight: 600 }}>
            {countSafeEndpoints(result.left)}{' '}
            <span style={{ fontWeight: 400, color: 'var(--ink-muted)' }}>
              ({result.left.cdnIllusion.exposedEndpoints} exposed)
            </span>
          </div>
          <div className="compare-cell mono" style={{ fontWeight: 600 }}>
            {countSafeEndpoints(result.right)}{' '}
            <span style={{ fontWeight: 400, color: 'var(--ink-muted)' }}>
              ({result.right.cdnIllusion.exposedEndpoints} exposed)
            </span>
          </div>

          {/* Email & DNSSEC */}
          <div className="compare-cell label-cell">Email &amp; DNSSEC</div>
          <div className="compare-cell">
            <VerdictBadge verdict={result.left.emailDns.verdict} />
            <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 4 }}>
              DNSSEC {result.left.emailDns.dnssec.enabled ? 'signed' : 'unsigned'} · MTA-STS{' '}
              {result.left.emailDns.mtaSts.mode ?? 'missing'}
            </div>
          </div>
          <div className="compare-cell">
            <VerdictBadge verdict={result.right.emailDns.verdict} />
            <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 4 }}>
              DNSSEC {result.right.emailDns.dnssec.enabled ? 'signed' : 'unsigned'} · MTA-STS{' '}
              {result.right.emailDns.mtaSts.mode ?? 'missing'}
            </div>
          </div>

          {/* SaaS Vendors */}
          <div className="compare-cell label-cell">SaaS Vendors PQC</div>
          <div className="compare-cell mono" style={{ fontWeight: 600 }}>
            {countSafeVendors(result.left)}{' '}
            <span style={{ fontWeight: 400, color: 'var(--ink-muted)' }}>
              ({result.left.cdnIllusion.exposedVendors} exposed)
            </span>
          </div>
          <div className="compare-cell mono" style={{ fontWeight: 600 }}>
            {countSafeVendors(result.right)}{' '}
            <span style={{ fontWeight: 400, color: 'var(--ink-muted)' }}>
              ({result.right.cdnIllusion.exposedVendors} exposed)
            </span>
          </div>

          {/* Priority Fixes */}
          <div className="compare-cell label-cell">Priority Fixes</div>
          <div className="compare-cell mono">{result.left.priorityRemediations.length}</div>
          <div className="compare-cell mono">{result.right.priorityRemediations.length}</div>
        </div>
      )}
    </div>
  );
}
