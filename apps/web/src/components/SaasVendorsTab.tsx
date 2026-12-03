import { Fragment, useState } from 'react';
import { Building2, Mail, X } from 'lucide-react';
import type { SaasVendorFinding } from '@quantafeed/core/browser';
import { CopyButton, VerdictBadge } from './VerdictBadge';

interface SaasVendorsTabProps {
  domain: string;
  vendors: SaasVendorFinding[];
  streaming?: boolean;
}

export function SaasVendorsTab({ domain, vendors, streaming }: SaasVendorsTabProps) {
  const [openDraftId, setOpenDraftId] = useState<string | null>(null);

  if (vendors.length === 0) {
    return (
      <div className="panel">
        <div className="empty-state">
          {streaming
            ? 'Discovering SaaS stack from passive DNS (SPF, TXT, MX, CNAME) and probing live operational endpoints…'
            : 'No third-party SaaS vendors were detected from passive DNS records for this domain.'}
        </div>
      </div>
    );
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <div className="panel-title">
          <Building2 size={14} strokeWidth={1.6} />
          <span>Third-Party SaaS Stack &amp; Operational Endpoint PQC Audit</span>
          <span className="meta-pill">{vendors.length} detected</span>
        </div>
        <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
          Probes real operational endpoints (not marketing homepages)
        </span>
      </div>

      <div className="table-scroll">
        <table className="metro-table">
          <thead>
            <tr>
              <th>Vendor</th>
              <th>DNS Signal</th>
              <th>Operational Endpoint Probed</th>
              <th>Negotiated Group</th>
              <th>Verdict</th>
              <th className="no-print" style={{ textAlign: 'right' }}>
                Action
              </th>
            </tr>
          </thead>
          <tbody>
            {vendors.map((v) => {
              const isOpen = openDraftId === v.id;
              const wire = v.tlsResult.wire;
              const mailtoSubject = encodeURIComponent(
                `Post-Quantum Cryptography (NSA PP-26-4956 / RFC 10024) Roadmap Inquiry — ${v.name}`,
              );
              const mailtoBody = encodeURIComponent(v.vendorInquiryDraft);

              return (
                <Fragment key={v.id}>
                  <tr className={isOpen ? 'expanded-parent' : undefined}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{v.name}</div>
                      <div style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>{v.category}</div>
                    </td>
                    <td>
                      <div className="group-chip-list">
                        {v.detectedVia.map((sig, i) => (
                          <span key={i} className="group-chip">
                            {sig}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <div className="mono" style={{ fontWeight: 500, fontSize: 12.5 }}>
                        {v.operationalHost}
                      </div>
                      {wire && (
                        <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                          {wire.negotiatedVersion} · {wire.latencyMs} ms
                        </div>
                      )}
                    </td>
                    <td>
                      {wire?.negotiatedGroup ? (
                        <div className="mono" style={{ fontSize: 12 }}>
                          <span style={{ color: 'var(--ink-muted)', marginRight: 5 }}>
                            {wire.negotiatedGroup.hex}
                          </span>
                          <span>{wire.negotiatedGroup.name}</span>
                        </div>
                      ) : (
                        <span className="mono" style={{ color: 'var(--ink-muted)' }}>
                          —
                        </span>
                      )}
                    </td>
                    <td>
                      <VerdictBadge verdict={v.verdict} />
                    </td>
                    <td className="no-print" style={{ textAlign: 'right' }}>
                      <button
                        type="button"
                        className={`btn btn-xs${isOpen ? ' btn-primary' : ''}`}
                        onClick={() => setOpenDraftId(isOpen ? null : v.id)}
                      >
                        <Mail size={12} strokeWidth={1.6} />
                        <span>{isOpen ? 'Hide Draft' : 'Draft Vendor Email'}</span>
                      </button>
                    </td>
                  </tr>

                  {isOpen && (
                    <tr>
                      <td colSpan={6} style={{ padding: 0 }}>
                        <div className="vendor-email-box">
                          <div
                            style={{
                              display: 'flex',
                              flexWrap: 'wrap',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              gap: 10,
                            }}
                          >
                            <div>
                              <strong style={{ fontSize: 13 }}>
                                NSA PP-26-4956 / CISA Vendor Inquiry Draft — {v.name}
                              </strong>
                              <span
                                style={{
                                  fontSize: 12,
                                  color: 'var(--ink-muted)',
                                  marginLeft: 8,
                                }}
                              >
                                Grounded in live probe of <span className="mono">{v.operationalHost}</span> for{' '}
                                <span className="mono">{domain}</span>
                              </span>
                            </div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                              <CopyButton
                                text={v.vendorInquiryDraft}
                                label="Copy Email"
                                className="btn btn-xs btn-primary"
                              />
                              <a
                                href={`mailto:?subject=${mailtoSubject}&body=${mailtoBody}`}
                                className="btn btn-xs"
                              >
                                Open Mail Client
                              </a>
                              <button
                                type="button"
                                className="btn btn-xs btn-ghost"
                                onClick={() => setOpenDraftId(null)}
                                aria-label="Close vendor email draft"
                              >
                                <X size={13} />
                              </button>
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
    </div>
  );
}
