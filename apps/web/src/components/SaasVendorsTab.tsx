import { Fragment, useState } from 'react';
import { ChevronDown, ChevronRight, Mail } from 'lucide-react';
import type { SaasVendorFinding } from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { statusLabel, verdictToTone } from '../lib/scan-model';
import { AreaSummaryCard, type SummaryBarRow, type SummaryTone } from './AreaSummaryCard';
import { CopyButton } from './VerdictBadge';

interface SaasVendorsTabProps {
  domain: string;
  vendors: SaasVendorFinding[];
  streaming?: boolean;
}

export function SaasVendorsTab({ domain, vendors, streaming }: SaasVendorsTabProps) {
  const { isSimple } = useAudience();
  const [openDraftId, setOpenDraftId] = useState<string | null>(null);

  if (vendors.length === 0) {
    return (
      <div className="qf-card-panel">
        <div className="clean-empty-state">
          {streaming
            ? isSimple
              ? `Finding connected apps from ${domain}’s public settings…`
              : `Discovering third-party SaaS endpoints from passive DNS (SPF, TXT, MX, CNAME)…`
            : 'No third-party apps were detected from public DNS records for this domain.'}
        </div>
      </div>
    );
  }

  const toneOrder: Record<SummaryTone, number> = { bad: 0, warn: 1, unknown: 2, good: 3 };
  const sorted = [...vendors].sort(
    (a, b) => toneOrder[verdictToTone(a.verdict)] - toneOrder[verdictToTone(b.verdict)],
  );

  const unitTones = sorted.map((v) => verdictToTone(v.verdict));
  const outdatedCount = unitTones.filter((t) => t === 'bad').length;
  const stopgapCount = unitTones.filter((t) => t === 'warn').length;
  const safeCount = unitTones.filter((t) => t === 'good').length;
  const total = Math.max(1, vendors.length);

  const bars: SummaryBarRow[] = [
    { key: 'good', label: isSimple ? 'Future-proof' : 'Quantum-safe', pct: Math.round((safeCount / total) * 100), tone: 'good' },
    { key: 'warn', label: isSimple ? 'Halfway' : 'Stopgap', pct: Math.round((stopgapCount / total) * 100), tone: 'warn' },
    { key: 'bad', label: isSimple ? 'Needs upgrade' : 'Outdated', pct: Math.round((outdatedCount / total) * 100), tone: 'bad' },
  ];

  return (
    <div className="area-page-stack">
      <AreaSummaryCard
        leftTitle={isSimple ? 'Apps still on older locks' : 'Apps behind on crypto'}
        leftSubtitle="You can ask them for an upgrade date."
        metricNum={outdatedCount}
        metricTotal={vendors.length}
        iconKind="apps"
        unitTones={unitTones}
        rightTitle="Apps by status"
        rightSubtitle="Share of connected apps."
        bars={bars}
      />

      <section className="qf-table-card" aria-label="Connected apps">
        <div className="qf-table-card-head">
          <h2 className="qf-table-card-title">Apps</h2>
        </div>

        <div className="table-scroll">
          <table className="qf-clean-table">
            <thead>
              <tr>
                <th>App</th>
                <th>{isSimple ? 'Current lock' : 'Now'}</th>
                <th>{isSimple ? 'Upgrade to' : 'Change to'}</th>
                <th>Used for</th>
                <th>Status</th>
                <th className="col-chevron" aria-label="Details" />
              </tr>
            </thead>
            <tbody>
              {sorted.map((v) => {
                const isOpen = openDraftId === v.id;
                const tone = verdictToTone(v.verdict);
                const wire = v.tlsResult.wire;
                const nowText = isSimple
                  ? tone === 'good'
                    ? 'Quantum-safe'
                    : tone === 'warn'
                      ? 'Halfway lock'
                      : 'Older lock'
                  : wire?.negotiatedGroup?.name ?? '—';
                const changeText =
                  tone === 'good' || tone === 'unknown' ? '' : isSimple ? 'Quantum-safe' : 'ML-KEM';

                const mailtoSubject = encodeURIComponent(
                  `Post-Quantum Cryptography (NSA PP-26-4956 / RFC 10024) Roadmap Inquiry — ${v.name}`,
                );
                const mailtoBody = encodeURIComponent(v.vendorInquiryDraft);

                return (
                  <Fragment key={v.id}>
                    <tr
                      className={`qf-data-row${isOpen ? ' is-open' : ''}`}
                      onClick={() => setOpenDraftId(isOpen ? null : v.id)}
                    >
                      <td>
                        <span className="cell-strong">{v.name}</span>
                      </td>
                      <td>
                        <span className={`cell-algo tone-${tone}${isSimple ? '' : ' mono'}`}>
                          {nowText}
                        </span>
                      </td>
                      <td>
                        {changeText ? (
                          <span className={`cell-algo tone-good${isSimple ? '' : ' mono'}`}>
                            {changeText}
                          </span>
                        ) : (
                          <span className="cell-muted">—</span>
                        )}
                      </td>
                      <td className="cell-muted">{v.category}</td>
                      <td>
                        <span className={`qf-status-pill is-${tone}`}>
                          {statusLabel(tone, isSimple)}
                        </span>
                      </td>
                      <td className="col-chevron">
                        <button
                          type="button"
                          className="row-chevron-btn"
                          aria-expanded={isOpen}
                          aria-label={`${isOpen ? 'Collapse' : 'Expand'} details and vendor email draft for ${v.name}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            setOpenDraftId(isOpen ? null : v.id);
                          }}
                        >
                          {isOpen ? <ChevronDown size={14} strokeWidth={1.8} /> : <ChevronRight size={14} strokeWidth={1.8} />}
                        </button>
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="wire-proof-row">
                        <td colSpan={6}>
                          <div className="wire-proof-drawer">
                            <div className="vendor-drawer-meta">
                              <div className="group-chip-list">
                                <span className="group-chip">
                                  Endpoint: {v.operationalHost}
                                </span>
                                {wire && (
                                  <span className="group-chip">
                                    {wire.negotiatedVersion} · {wire.latencyMs} ms
                                  </span>
                                )}
                                {v.detectedVia.map((sig, i) => (
                                  <span key={i} className="group-chip">
                                    {sig}
                                  </span>
                                ))}
                              </div>
                              <div className="no-print" style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                                <CopyButton
                                  text={v.vendorInquiryDraft}
                                  label="Copy Vendor Email"
                                  className="btn btn-xs btn-primary"
                                />
                                <a
                                  href={`mailto:?subject=${mailtoSubject}&body=${mailtoBody}`}
                                  className="btn btn-xs"
                                >
                                  <Mail size={12} strokeWidth={1.7} />
                                  <span>Open Mail</span>
                                </a>
                              </div>
                            </div>
                            <pre className="vendor-email-pre">{v.vendorInquiryDraft}</pre>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
