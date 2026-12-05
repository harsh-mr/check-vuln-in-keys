import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Download, RefreshCw, ShieldAlert } from 'lucide-react';
import { copyToClipboard } from '../lib/exporters';

interface SubdomainMeasurement {
  host: string;
  verdict: string;
  group?: string;
  latencyMs: number;
}

interface CdnIllusionEntry {
  domain: string;
  name: string;
  category: string;
  apexVerdict: string;
  apexGroup: string;
  apexLatencyMs: number;
  subdomainsChecked: number;
  subdomainsExposed: number;
  subdomainsProtected: number;
  hasCdnIllusion: boolean;
  grade: string;
  score: number;
  subdomains: SubdomainMeasurement[];
  opensslCmd: string;
}

interface CdnIllusionDataset {
  generatedAt: string;
  advisory: string;
  methodology: string;
  totals: {
    domainsScanned: number;
    apexVerified: number;
    apexPqcReady: number;
    apexPqcPct: number;
    cdnIllusionCount: number;
    cdnIllusionPctOfPqcApex: number;
    fullyPqcReadyCount: number;
    fullyPqcReadyPct: number;
    totalOperationalEndpointsChecked: number;
    exposedOperationalEndpoints: number;
  };
  entries: CdnIllusionEntry[];
}

interface CdnIllusionReportViewProps {
  onLiveRescan: (domain: string) => void;
  onNavigatePath: (path: string) => void;
}

type FilterMode = 'all' | 'illusion' | 'exposed_apex' | 'hall_of_fame';

export function CdnIllusionReportView({
  onLiveRescan,
  onNavigatePath,
}: CdnIllusionReportViewProps) {
  const [dataset, setDataset] = useState<CdnIllusionDataset | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<FilterMode>('all');
  const [copiedDomain, setCopiedDomain] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch('/data/cdn-illusion-2026.json')
      .then((res) => {
        if (!res.ok) throw new Error(`Failed to load report dataset (${res.status})`);
        return res.json() as Promise<CdnIllusionDataset>;
      })
      .then((data) => {
        if (active) {
          setDataset(data);
          setError(null);
        }
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to load CDN Illusion report.');
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const filtered = useMemo(() => {
    const entries = dataset?.entries ?? [];
    if (filter === 'illusion') return entries.filter((e) => e.hasCdnIllusion);
    if (filter === 'exposed_apex') {
      return entries.filter(
        (e) => e.apexVerdict === 'PP_26_4956_EXPOSED' || e.apexVerdict === 'CNSA_1_INTERIM',
      );
    }
    if (filter === 'hall_of_fame') {
      return entries.filter(
        (e) =>
          (e.apexVerdict === 'CNSA_2_READY' || e.apexVerdict === 'RFC_10024_HYBRID') &&
          e.subdomainsExposed === 0,
      );
    }
    return entries;
  }, [dataset, filter]);

  const t = dataset?.totals;

  return (
    <div className="area-page-stack seo-landing-stack">
      <div className="page-header-row">
        <div>
          <div className="seo-eyebrow mono">
            <ShieldAlert size={13} strokeWidth={1.8} />
            <span>LIVE WIRE RESEARCH DATASET · {dataset ? new Date(dataset.generatedAt).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) : 'DEC 2026'}</span>
          </div>
          <h1 className="page-h1">State of the CDN Illusion (December 2026)</h1>
          <p className="page-sub">
            Live raw-wire RFC 10024 TLS 1.3 audit of 50 major Tech, AI, Cloud, Finance &amp; Government domains comparing homepage CDN protection against operational subdomains (api, auth, login, app, mail, docs).
          </p>
        </div>

        <a href="/data/cdn-illusion-2026.json" download className="qf-pill-btn sm">
          <Download size={12} strokeWidth={1.8} />
          <span>Download JSON</span>
        </a>
      </div>

      {error && (
        <div className="inline-error" role="alert">
          <span>{error}</span>
        </div>
      )}

      {t && (
        <section className="seo-kpi-grid" aria-label="Headline report metrics">
          <div className="qf-card-panel seo-kpi-card">
            <div className="seo-kpi-label mono">HOMEPAGES WITH ML-KEM</div>
            <div className="seo-kpi-num tabular tone-good">{t.apexPqcPct}%</div>
            <div className="seo-kpi-sub">
              {t.apexPqcReady} of {t.apexVerified} verified apex domains negotiate PQC
            </div>
          </div>

          <div className="qf-card-panel seo-kpi-card">
            <div className="seo-kpi-label mono">CDN ILLUSION RATE</div>
            <div className="seo-kpi-num tabular tone-bad">{t.cdnIllusionPctOfPqcApex}%</div>
            <div className="seo-kpi-sub">
              {t.cdnIllusionCount} PQC-ready homepages still expose classical operational subdomains
            </div>
          </div>

          <div className="qf-card-panel seo-kpi-card">
            <div className="seo-kpi-label mono">EXPOSED SUBDOMAINS</div>
            <div className="seo-kpi-num tabular tone-warn">
              {t.exposedOperationalEndpoints}/{t.totalOperationalEndpointsChecked}
            </div>
            <div className="seo-kpi-sub">Live api/auth/login/app/mail/docs endpoints on classical ECC</div>
          </div>

          <div className="qf-card-panel seo-kpi-card">
            <div className="seo-kpi-label mono">FULLY QUANTUM-READY</div>
            <div className="seo-kpi-num tabular">{t.fullyPqcReadyPct}%</div>
            <div className="seo-kpi-sub">
              {t.fullyPqcReadyCount} of {t.apexVerified} clean on both homepage &amp; subdomains
            </div>
          </div>
        </section>
      )}

      {/* Filter Pills */}
      <div className="qf-segment-pills no-print" role="tablist" aria-label="Filter report results">
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'all'}
          className={`qf-seg-pill${filter === 'all' ? ' active' : ''}`}
          onClick={() => setFilter('all')}
        >
          All ({dataset?.entries.length ?? 50})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'illusion'}
          className={`qf-seg-pill${filter === 'illusion' ? ' active' : ''}`}
          onClick={() => setFilter('illusion')}
        >
          CDN Illusion ({t?.cdnIllusionCount ?? 0})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'exposed_apex'}
          className={`qf-seg-pill${filter === 'exposed_apex' ? ' active' : ''}`}
          onClick={() => setFilter('exposed_apex')}
        >
          Homepage Exposed ({(t?.apexVerified ?? 0) - (t?.apexPqcReady ?? 0)})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'hall_of_fame'}
          className={`qf-seg-pill${filter === 'hall_of_fame' ? ' active' : ''}`}
          onClick={() => setFilter('hall_of_fame')}
        >
          Hall of Fame ({t?.fullyPqcReadyCount ?? 0})
        </button>
      </div>

      {/* Results Table */}
      <section className="qf-table-card" aria-label="50-domain live post-quantum audit results">
        {loading ? (
          <div className="clean-empty-state">
            <span className="spinner" />
            <span>Loading live wire dataset…</span>
          </div>
        ) : (
          <div className="table-scroll">
            <table className="qf-clean-table">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Category</th>
                  <th>Grade</th>
                  <th>Homepage KEX</th>
                  <th>Operational Subdomains Exposed</th>
                  <th style={{ textAlign: 'right' }}>Verify</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((row) => {
                  const tone =
                    row.hasCdnIllusion || row.apexVerdict === 'PP_26_4956_EXPOSED'
                      ? 'bad'
                      : row.apexVerdict === 'CNSA_1_INTERIM'
                        ? 'warn'
                        : 'good';
                  const exposedList = row.subdomains.filter(
                    (s) => s.verdict === 'PP_26_4956_EXPOSED' || s.verdict === 'CNSA_1_INTERIM',
                  );

                  return (
                    <tr
                      key={row.domain}
                      className="qf-data-row"
                      onClick={() => onNavigatePath(`/report/${encodeURIComponent(row.domain)}`)}
                    >
                      <td>
                        <div className="cell-strong mono">{row.domain}</div>
                        {row.hasCdnIllusion && (
                          <div className="mono tone-bad" style={{ fontSize: 11 }}>
                            CDN Illusion
                          </div>
                        )}
                      </td>
                      <td className="cell-muted">{row.category}</td>
                      <td>
                        <span className={`mono tabular tone-${tone}`} style={{ fontWeight: 700 }}>
                          {row.grade} · {row.score}
                        </span>
                      </td>
                      <td className="mono">{row.apexGroup}</td>
                      <td>
                        <div className="mono tabular">
                          {row.subdomainsExposed}/{row.subdomainsChecked} exposed
                        </div>
                        {exposedList.length > 0 && (
                          <div className="cell-muted mono" style={{ fontSize: 11 }}>
                            {exposedList.map((s) => `${s.host} (${s.group ?? s.verdict})`).join(', ')}
                          </div>
                        )}
                      </td>
                      <td
                        style={{ textAlign: 'right' }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div style={{ display: 'inline-flex', gap: 6 }}>
                          <button
                            type="button"
                            className="qf-pill-btn sm"
                            title="Copy openssl s_client reproduction command"
                            onClick={async () => {
                              if (await copyToClipboard(row.opensslCmd)) {
                                setCopiedDomain(row.domain);
                                window.setTimeout(() => setCopiedDomain(null), 1500);
                              }
                            }}
                          >
                            {copiedDomain === row.domain ? (
                              <Check size={11} strokeWidth={2} />
                            ) : (
                              <Copy size={11} strokeWidth={1.7} />
                            )}
                            <span>openssl</span>
                          </button>
                          <button
                            type="button"
                            className="qf-pill-btn sm"
                            onClick={() => onLiveRescan(row.domain)}
                          >
                            <RefreshCw size={11} strokeWidth={1.8} />
                            <span>Live scan</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {dataset && (
        <section className="qf-card-panel">
          <h2 className="seo-section-h2">Reproducible methodology</h2>
          <p className="page-sub" style={{ marginBottom: 10 }}>
            {dataset.methodology}
          </p>
          <p className="mono" style={{ fontSize: 12, margin: 0 }}>
            Re-run this entire benchmark locally: <code>pnpm run scan:report</code> or single host:{' '}
            <code>npx quantafeed-pqc-scan domain stripe.com</code>
          </p>
        </section>
      )}
    </div>
  );
}
