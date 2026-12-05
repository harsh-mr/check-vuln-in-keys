import { Fragment, useState } from 'react';
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Info } from 'lucide-react';
import type { EmailDnsAudit, Port25Status } from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { buildEmailCheckRows, statusLabel } from '../lib/scan-model';
import { AreaSummaryCard, type SummaryBarRow, type SummaryTone } from './AreaSummaryCard';
import { DiffBlock } from './DiffBlock';

interface EmailDnsTabProps {
  emailDns?: EmailDnsAudit;
  streaming?: boolean;
}

const PORT25_NOTE: Record<Port25Status, string> = {
  open: 'Direct SMTP STARTTLS handshake completed over port 25.',
  egress_blocked:
    'Outbound TCP/25 is blocked by this hosting network — MX mail servers were not falsely failed. Run `npx quantafeed-pqc-scan domain <domain>` locally for direct port-25 checks.',
  timeout: 'SMTP port-25 probe timed out.',
  skipped: 'Direct SMTP port-25 probing was skipped in this mode.',
};

export function EmailDnsTab({ emailDns, streaming }: EmailDnsTabProps) {
  const { isSimple } = useAudience();
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (!emailDns) {
    return (
      <div className="qf-card-panel">
        <div className="clean-empty-state">
          {streaming
            ? isSimple
              ? 'Checking email signing keys and domain protection…'
              : 'Inspecting DNSSEC, MTA-STS, DANE/TLSA, DKIM selectors, and MX records…'
            : 'No email audit data available.'}
        </div>
      </div>
    );
  }

  const rows = buildEmailCheckRows(emailDns);
  const outdatedCount = rows.filter((r) => r.tone === 'bad').length;
  const stopgapCount = rows.filter((r) => r.tone === 'warn').length;
  const safeCount = rows.filter((r) => r.tone === 'good').length;
  const uncheckedCount = rows.filter((r) => r.tone === 'unknown').length;

  const toneOrder: Record<SummaryTone, number> = { bad: 0, warn: 1, unknown: 2, good: 3 };
  const sortedRows = [...rows].sort((a, b) => toneOrder[a.tone] - toneOrder[b.tone]);
  const unitTones = sortedRows.map((r) => r.tone);

  const total = Math.max(1, rows.length);
  const bars: SummaryBarRow[] = [
    ...(outdatedCount > 0
      ? [{ key: 'bad', label: isSimple ? 'Needs upgrade' : 'Outdated', pct: Math.round((outdatedCount / total) * 100), tone: 'bad' as SummaryTone }]
      : []),
    ...(stopgapCount > 0
      ? [{ key: 'warn', label: isSimple ? 'Halfway' : 'Stopgap', pct: Math.round((stopgapCount / total) * 100), tone: 'warn' as SummaryTone }]
      : []),
    ...(safeCount > 0
      ? [{ key: 'good', label: isSimple ? 'Future-proof' : 'Safe', pct: Math.round((safeCount / total) * 100), tone: 'good' as SummaryTone }]
      : []),
    ...(uncheckedCount > 0
      ? [{ key: 'unknown', label: 'Not checked', pct: Math.round((uncheckedCount / total) * 100), tone: 'unknown' as SummaryTone }]
      : []),
  ];

  const sizeCheck = emailDns.dnssec.sizeCheck;
  const dnskeyBytes = sizeCheck?.dnskeyResponseBytes;
  const udpLimit = sizeCheck?.udpLimitBytes ?? 1232;
  const dnsFillPct =
    dnskeyBytes !== undefined ? Math.min(100, Math.round((dnskeyBytes / udpLimit) * 100)) : 0;
  const dnsBarTone: SummaryTone =
    dnskeyBytes === undefined
      ? 'unknown'
      : dnskeyBytes > udpLimit
        ? 'bad'
        : dnskeyBytes > Math.round(udpLimit * 0.78)
          ? 'warn'
          : 'good';

  const tcpBadge = (() => {
    if (!sizeCheck) return null;
    switch (sizeCheck.tcpFallbackStatus) {
      case 'open':
        return {
          tone: 'good' as const,
          label: isSimple ? 'TCP backup works' : `TCP/53 open${sizeCheck.tcpTestedServer ? ` (${sizeCheck.tcpTestedServer})` : ''}`,
        };
      case 'refused':
        return {
          tone: 'bad' as const,
          label: isSimple ? 'TCP backup refused' : 'TCP/53 refused',
        };
      case 'blocked_or_timeout':
        return {
          tone: 'warn' as const,
          label: isSimple ? 'TCP backup not verified' : 'TCP/53 blocked / timed out',
        };
      default:
        return {
          tone: 'unknown' as const,
          label: isSimple ? 'TCP backup not checked' : 'TCP/53 skipped',
        };
    }
  })();

  return (
    <div className="area-page-stack">
      <AreaSummaryCard
        leftTitle={isSimple ? 'Email checks needing upgrade' : 'Outdated email checks'}
        leftSubtitle={
          isSimple
            ? 'Email keys or domain settings that need updating.'
            : 'Keys or records that need replacing.'
        }
        metricNum={outdatedCount}
        metricTotal={rows.length}
        iconKind="mail"
        unitTones={unitTones}
        rightTitle="Checks by status"
        rightSubtitle="Share of email checks."
        bars={bars}
      />

      {sizeCheck && (
        <section className="qf-compat-card" aria-label="DNS packet size and TCP fallback headroom">
          <div className="qf-compat-head">
            <div>
              <h2 className="qf-compat-title">
                {isSimple
                  ? 'Will bigger domain keys break DNS lookups?'
                  : 'DNS packet size & TCP/53 headroom (1,232 B UDP limit)'}
              </h2>
              <p className="qf-compat-sub">{sizeCheck.summary}</p>
            </div>
            {tcpBadge && (
              <span className={`qf-status-pill is-${tcpBadge.tone}`}>{tcpBadge.label}</span>
            )}
          </div>

          {dnskeyBytes !== undefined && (
            <div className="qf-meter-block">
              <div className="qf-meter-labels mono">
                <span>
                  DNSKEY answer: <strong>{dnskeyBytes.toLocaleString()} B</strong> of{' '}
                  {udpLimit.toLocaleString()} B UDP limit
                  {sizeCheck.signedAnswerBytes !== undefined
                    ? ` · Signed SOA: ${sizeCheck.signedAnswerBytes.toLocaleString()} B`
                    : ''}
                </span>
                <span>
                  {sizeCheck.headroomBytes !== undefined
                    ? sizeCheck.headroomBytes >= 0
                      ? `${sizeCheck.headroomBytes.toLocaleString()} B headroom`
                      : `${Math.abs(sizeCheck.headroomBytes).toLocaleString()} B over UDP MTU`
                    : ''}
                </span>
              </div>
              <div className="qf-meter-track" role="progressbar" aria-valuenow={dnsFillPct} aria-valuemin={0} aria-valuemax={100}>
                <div className={`qf-meter-fill tone-${dnsBarTone}`} style={{ width: `${Math.max(4, dnsFillPct)}%` }} />
              </div>
            </div>
          )}

          {sizeCheck.projections.length > 0 && (
            <div className="qf-proj-grid">
              {sizeCheck.projections.map((proj) => (
                <div
                  key={proj.algorithm}
                  className={`qf-proj-chip${proj.exceedsUdpLimit ? ' is-over' : ' is-ok'}`}
                  title={proj.note}
                >
                  <span className="qf-proj-alg mono">{proj.algorithm}</span>
                  <span className="qf-proj-bytes mono tabular">~{proj.estimatedBytes.toLocaleString()} B</span>
                  <span className="qf-proj-status">
                    {proj.exceedsUdpLimit ? 'Forces TCP' : 'Fits UDP'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      <section className="qf-table-card" aria-label="Email records">
        <div className="qf-table-card-head">
          <h2 className="qf-table-card-title">{isSimple ? 'Email checks' : 'Records'}</h2>
        </div>

        <div className="table-scroll">
          <table className="qf-clean-table">
            <thead>
              <tr>
                <th>{isSimple ? 'Check' : 'Record'}</th>
                <th>Now</th>
                <th>{isSimple ? 'Upgrade to' : 'Change to'}</th>
                <th>Type</th>
                <th>Status</th>
                <th className="col-chevron" aria-label="Details" />
              </tr>
            </thead>
            <tbody>
              {sortedRows.map((row) => {
                const isOpen = expandedId === row.id;
                const dkimMatch =
                  row.type === 'DKIM'
                    ? emailDns.dkim.find((d) => `dkim-${d.recordName}` === row.id)
                    : undefined;
                const matchingRem =
                  (dkimMatch
                    ? emailDns.remediations.find(
                        (rem) =>
                          rem.id.toLowerCase().includes(dkimMatch.selector.toLowerCase()) ||
                          rem.title.toLowerCase().includes(`"${dkimMatch.selector.toLowerCase()}"`),
                      )
                    : undefined) ??
                  emailDns.remediations.find((rem) => {
                    const hay = `${rem.title} ${rem.summary}`.toLowerCase();
                    return hay.includes(row.type.toLowerCase());
                  });
                return (
                  <Fragment key={row.id}>
                    <tr
                      className={`qf-data-row${isOpen ? ' is-open' : ''}`}
                      onClick={() => setExpandedId(isOpen ? null : row.id)}
                    >
                      <td>
                        <div className="cell-primary-stack">
                          <span className={`cell-strong${isSimple ? '' : ' mono'}`}>
                            {isSimple ? row.simpleLabel : row.record}
                          </span>
                          {isSimple && <span className="cell-sub mono">{row.record}</span>}
                          {dkimMatch && dkimMatch.reassemblyValid === false && (
                            <span className="cell-sub is-trans-bad">
                              Split TXT broken — key did not reassemble
                            </span>
                          )}
                          {dkimMatch &&
                            dkimMatch.reassemblyValid === true &&
                            dkimMatch.chunkCount !== undefined &&
                            dkimMatch.chunkCount > 1 && (
                              <span className="cell-sub mono">
                                {dkimMatch.chunkCount} split TXT chunks ({dkimMatch.totalTxtBytes ?? '—'} B) · valid
                              </span>
                            )}
                        </div>
                      </td>
                      <td>
                        <span className={`cell-algo tone-${row.tone}${isSimple ? '' : ' mono'}`}>
                          {isSimple ? row.simpleNow : row.now}
                        </span>
                      </td>
                      <td>
                        {(isSimple ? row.simpleChangeTo : row.changeTo) ? (
                          <span className={`cell-algo tone-good${isSimple ? '' : ' mono'}`}>
                            {isSimple ? row.simpleChangeTo : row.changeTo}
                          </span>
                        ) : (
                          <span className="cell-muted">—</span>
                        )}
                      </td>
                      <td className="cell-muted">{row.type}</td>
                      <td>
                        <span className={`qf-status-pill is-${row.tone}`}>
                          {statusLabel(row.tone, isSimple)}
                        </span>
                      </td>
                      <td className="col-chevron">
                        <button
                          type="button"
                          className="row-chevron-btn"
                          aria-expanded={isOpen}
                          aria-label={`${isOpen ? 'Collapse' : 'Expand'} ${row.type} details`}
                          onClick={(e) => {
                            e.stopPropagation();
                            setExpandedId(isOpen ? null : row.id);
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
                            <p style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>{row.detail}</p>

                            {dkimMatch && (dkimMatch.healthNote || dkimMatch.healthWarning) && (
                              <div
                                className={`qf-health-strip ${dkimMatch.reassemblyValid === false ? 'is-bad' : 'is-good'}`}
                              >
                                {dkimMatch.reassemblyValid === false ? (
                                  <AlertTriangle size={14} strokeWidth={1.8} style={{ flexShrink: 0, marginTop: 2 }} />
                                ) : (
                                  <CheckCircle2 size={14} strokeWidth={1.8} style={{ flexShrink: 0, marginTop: 2 }} />
                                )}
                                <span>
                                  <strong>
                                    {dkimMatch.reassemblyValid === false
                                      ? 'DKIM TXT reassembly failed: '
                                      : 'DKIM TXT record health: '}
                                  </strong>
                                  {dkimMatch.healthWarning ?? dkimMatch.healthNote}
                                </span>
                              </div>
                            )}

                            {row.type === 'DNSSEC' && emailDns.dnssec.algorithms.length > 0 && (
                              <div className="group-chip-list">
                                {emailDns.dnssec.algorithms.map((alg, i) => (
                                  <span key={i} className="group-chip">
                                    Alg {alg.id} · {alg.name}
                                    {alg.keyBits ? ` (${alg.keyBits}-bit)` : ''}
                                  </span>
                                ))}
                              </div>
                            )}

                            {row.type === 'MTA-STS' && emailDns.mtaSts.maxAge !== undefined && (
                              <div className="mono" style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                                max_age: {emailDns.mtaSts.maxAge}s
                                {emailDns.mtaSts.mxPatterns?.length
                                  ? ` · mx: ${emailDns.mtaSts.mxPatterns.join(', ')}`
                                  : ''}
                              </div>
                            )}

                            {row.type === 'DANE' && emailDns.mxHosts.length > 0 && (
                              <div className="group-chip-list">
                                {emailDns.mxHosts.map((mx) => (
                                  <span key={mx.exchange} className="group-chip">
                                    MX {mx.priority} · {mx.exchange}
                                    {mx.provider ? ` (${mx.provider})` : ''}
                                  </span>
                                ))}
                              </div>
                            )}

                            {matchingRem && <DiffBlock item={matchingRem} domain={emailDns.domain} />}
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

      {!isSimple && (
        <div className="port25-notice subtle">
          <Info size={14} strokeWidth={1.7} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{PORT25_NOTE[emailDns.port25Status] ?? PORT25_NOTE.skipped}</span>
        </div>
      )}
    </div>
  );
}
