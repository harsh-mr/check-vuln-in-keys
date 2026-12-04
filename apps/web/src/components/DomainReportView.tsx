import { useEffect, useRef, useState, type ReactNode } from 'react';
import {
  Award,
  Bot,
  Check,
  ChevronDown,
  ChevronUp,
  Columns2,
  Copy,
  Download,
  Printer,
  RefreshCw,
  Share2,
  Square,
} from 'lucide-react';
import type {
  ExposureReport,
  LocalAndRepoAudit,
  RemediationDiff,
} from '@quantafeed/core/browser';
import {
  buildAgentFixPrompt,
  buildBadgeMarkdown,
  buildCycloneDxCbom,
  buildSlackSummary,
  copyToClipboard,
  downloadJson,
} from '../lib/exporters';
import {
  VERDICT_META,
  computeQuantumScore,
  deriveLiveIllusion,
  getCnsa2DaysRemaining,
  isPqcProtected,
  type LiveScanProgress,
} from '../lib/verdict';
import { useAudience } from '../lib/audience';
import { buildReportSummary } from '../lib/report-summary';
import { DiffBlock } from './DiffBlock';
import { EmailDnsTab } from './EmailDnsTab';
import { FixPlaybookPanel } from './FixPlaybookPanel';
import { LocalRepoPanel } from './LocalRepoPanel';
import { SaasVendorsTab } from './SaasVendorsTab';
import { CheckTiles, DoorMap } from './DoorMap';
import { ReportOverview } from './ReportOverview';
import { TlsSubdomainsTab } from './TlsSubdomainsTab';
import { VerdictBadge } from './VerdictBadge';

type WorkspaceTab = 'fix_first' | 'tls' | 'email' | 'saas' | 'local';

interface DomainReportViewProps {
  live: LiveScanProgress;
  localAudit: LocalAndRepoAudit | null;
  onAttachLocalAudit: (audit: LocalAndRepoAudit) => void;
  onTriggerFileImport: () => void;
  onRescanLive: (domain: string) => void;
  onCancelScan?: () => void;
  onCompareWith?: (domainA: string, domainB: string) => void;
}

function collectRemediations(
  live: LiveScanProgress,
  mergedLocal: LocalAndRepoAudit | null,
): RemediationDiff[] {
  const seen = new Set<string>();
  const out: RemediationDiff[] = [];

  const push = (r: RemediationDiff) => {
    const key = r.id || `${r.stack}:${r.title}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(r);
  };

  if (live.report) {
    live.report.priorityRemediations.forEach(push);
  } else {
    if (live.apex) live.apex.remediations.forEach(push);
    live.subdomains.forEach((s) => s.remediations.forEach(push));
    live.emailDns?.remediations.forEach(push);
  }

  if (mergedLocal) {
    mergedLocal.codeFindings.forEach((cf) => push(cf.remediation));
    mergedLocal.sshKeys.forEach((k) => {
      if (k.remediation) push(k.remediation);
    });
  }

  const sevRank: Record<string, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    info: 3,
    pass: 4,
  };
  return out.sort((a, b) => (sevRank[a.severity] ?? 5) - (sevRank[b.severity] ?? 5));
}

/** In Simple mode, technical tables sit behind one button under the tab's picture. */
function SimpleDetails({ children }: { children: ReactNode }) {
  const { isSimple } = useAudience();
  const [open, setOpen] = useState(false);
  if (!isSimple) return <>{children}</>;
  return (
    <div className="simple-details">
      <button
        type="button"
        className="fix-toggle simple-details-toggle no-print"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        <span>{open ? 'Hide technical details' : 'Show technical details'}</span>
        {open ? <ChevronUp size={14} strokeWidth={1.8} /> : <ChevronDown size={14} strokeWidth={1.8} />}
      </button>
      {open && children}
    </div>
  );
}

export function DomainReportView({
  live,
  localAudit,
  onAttachLocalAudit,
  onTriggerFileImport,
  onRescanLive,
  onCancelScan,
  onCompareWith,
}: DomainReportViewProps) {
  const { isSimple } = useAudience();
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('fix_first');
  const [slackCopied, setSlackCopied] = useState(false);
  const [agentCopied, setAgentCopied] = useState(false);
  const [badgeCopied, setBadgeCopied] = useState(false);
  const [showBadgePreview, setShowBadgePreview] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!exportOpen) return;
    const onOutsideClick = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setExportOpen(false);
    };
    document.addEventListener('mousedown', onOutsideClick);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onOutsideClick);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [exportOpen]);

  const report = live.report;
  const effectiveLocal = localAudit ?? report?.localAudit ?? null;
  const illusion = deriveLiveIllusion(live, effectiveLocal);
  const daysRemaining = report?.cnsa2DaysRemaining ?? getCnsa2DaysRemaining();
  const remediations = collectRemediations(live, effectiveLocal);

  const apex = report?.apex ?? live.apex;
  const subdomains = report?.subdomains ?? live.subdomains;
  const emailDns = report?.emailDns ?? live.emailDns;
  const saasVendors = report?.saasVendors ?? live.saasVendors;
  const quantumScore = computeQuantumScore(apex, subdomains, emailDns, saasVendors, effectiveLocal);
  const summary = buildReportSummary({
    domain: live.domain,
    streaming: live.streaming,
    isSimple,
    apex,
    subdomains,
    emailDns,
    saasVendors,
    localAudit: effectiveLocal,
  });

  const allEndpoints = [...(apex ? [apex] : []), ...subdomains];
  const pqcEndpoints = allEndpoints.filter((e) => isPqcProtected(e.verdict)).length;
  const pqcVendors = saasVendors.filter((v) => isPqcProtected(v.verdict)).length;
  const emailStrip = summary.strips.find((r) => r.key === 'email');
  const appsStrip = summary.strips.find((r) => r.key === 'apps');
  // Simple-mode tab counts = items needing attention, matching the overview rows.
  const outdatedEndpoints = allEndpoints.filter((e) => e.verdict === 'PP_26_4956_EXPOSED').length;
  const latestTelemetry =
    live.telemetry.length > 0 ? live.telemetry[live.telemetry.length - 1] : null;

  const buildReportForExport = (): ExposureReport | null => {
    if (report) return report;
    if (!apex) return null;
    return {
      id: `live-${live.domain}`,
      domain: live.domain,
      scannedAt: live.startedAt,
      mode: 'live',
      durationMs: 0,
      overallVerdict: illusion.surfaceVerdict,
      cnsa2DaysRemaining: daysRemaining,
      cdnIllusion: illusion,
      apex,
      subdomains,
      emailDns: emailDns ?? {
        domain: live.domain,
        dnssec: { enabled: false, authenticatedData: false, algorithms: [], verdict: 'INCONCLUSIVE', summary: 'Pending' },
        mtaSts: { hasRecord: false, policyFetched: false, verdict: 'INCONCLUSIVE', summary: 'Pending' },
        dane: { hasTlsa: false, records: [], verdict: 'INCONCLUSIVE', summary: 'Pending' },
        dkim: [],
        mxHosts: [],
        port25Status: 'skipped',
        verdict: 'INCONCLUSIVE',
        summary: 'Pending',
        remediations: [],
      },
      saasVendors,
      localAudit: effectiveLocal ?? undefined,
      priorityRemediations: remediations,
      stats: {
        totalChecked: allEndpoints.length + saasVendors.length,
        cnsa2Ready: allEndpoints.filter((e) => e.verdict === 'CNSA_2_READY').length,
        hybridReady: allEndpoints.filter((e) => e.verdict === 'RFC_10024_HYBRID').length,
        interim: allEndpoints.filter((e) => e.verdict === 'CNSA_1_INTERIM').length,
        exposed: illusion.exposedEndpoints + illusion.exposedVendors,
        inconclusive: allEndpoints.filter((e) => e.verdict === 'INCONCLUSIVE').length,
      },
    };
  };

  const handleCopyAgentPrompt = async () => {
    const exp = buildReportForExport();
    if (!exp) return;
    const ok = await copyToClipboard(buildAgentFixPrompt(exp, quantumScore, effectiveLocal));
    if (ok) {
      setAgentCopied(true);
      window.setTimeout(() => setAgentCopied(false), 1800);
    }
  };

  const actionStripRef = useRef<HTMLDivElement | null>(null);
  const openTab = (tab: WorkspaceTab) => {
    setActiveTab(tab);
    window.requestAnimationFrame(() =>
      actionStripRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }),
    );
  };

  const handleJumpToFix = () => {
    setActiveTab('fix_first');
    window.requestAnimationFrame(() => {
      document.getElementById('fix-playbook')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  };

  const handleCopySlack = async () => {
    const exp = buildReportForExport();
    if (!exp) return;
    const ok = await copyToClipboard(buildSlackSummary(exp, effectiveLocal));
    if (ok) {
      setSlackCopied(true);
      window.setTimeout(() => setSlackCopied(false), 1800);
    }
    setExportOpen(false);
  };

  const handleDownloadCbom = () => {
    const exp = buildReportForExport();
    if (!exp) return;
    const cbom = buildCycloneDxCbom(exp, effectiveLocal);
    downloadJson(`quantafeed-cbom-${live.domain}.cdx.json`, cbom);
    setExportOpen(false);
  };

  const handleCopyBadge = async () => {
    const md = buildBadgeMarkdown(live.domain, window.location.origin);
    const ok = await copyToClipboard(md);
    setShowBadgePreview((v) => !v);
    if (ok) {
      setBadgeCopied(true);
      window.setTimeout(() => setBadgeCopied(false), 1800);
    }
    setExportOpen(false);
  };

  const emailStatusLabel = emailDns
    ? isSimple
      ? emailDns.remediations.length === 0
        ? 'OK'
        : String(emailDns.remediations.length)
      : emailDns.dnssec.enabled
        ? 'Signed'
        : 'Unsigned'
    : '…';
  const exportReport = buildReportForExport();

  return (
    <div className="report-wrap">
      {/* Print-Only Executive CISO Brief Header */}
      <div className="print-only">
        <div className="print-header">
          <div>
            <div className="mono" style={{ fontSize: 10, letterSpacing: '0.06em', textTransform: 'uppercase' }}>
              quantafeed · Executive Post-Quantum Cryptography Exposure Brief
            </div>
            <h1 style={{ fontSize: 20, marginTop: 4 }}>{live.domain}</h1>
          </div>
          <div className="mono" style={{ textAlign: 'right', fontSize: 10 }}>
            <div>Reference: NSA PP-26-4956 (Dec 2, 2026) · RFC 10024</div>
            <div>
              Generated: {(report?.scannedAt ?? live.startedAt).slice(0, 19).replace('T', ' ')} UTC ·{' '}
              {daysRemaining}d to CNSA 2.0 (Jan 1, 2027)
            </div>
          </div>
        </div>
      </div>

      {/* Domain Meta Header */}
      <div className="report-meta-bar no-print">
        <div className="report-domain-heading">
          <h2 className="report-domain-title">{live.domain}</h2>
          {live.streaming && (
            <span className="meta-pill" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <span className="spinner" />
              <span>
                {!apex
                  ? isSimple
                    ? 'Checking website…'
                    : 'PROBING APEX…'
                  : isSimple
                    ? `Checking subdomains & apps (${subdomains.length})…`
                    : `SCANNING SURFACE (${subdomains.length} subs)…`}
              </span>
            </span>
          )}
          {report?.mode === 'demo' && (
            <span className="meta-pill accent-pill">{isSimple ? 'Sample report' : 'OFFLINE SAMPLE'}</span>
          )}
        </div>
        <div className="report-meta-right">
          {report && (
            <span>
              {report.durationMs > 0 ? `${(report.durationMs / 1000).toFixed(1)}s` : 'instant'} ·{' '}
              {new Date(report.scannedAt).toLocaleTimeString()}
            </span>
          )}
          {onCompareWith && report?.mode !== 'demo' && (
            <button
              type="button"
              className="btn btn-xs"
              onClick={() =>
                onCompareWith(
                  live.domain,
                  live.domain.toLowerCase() === 'google.com' ? 'cloudflare.com' : 'google.com',
                )
              }
              title="Compare live side-by-side against a top benchmark site"
            >
              <Columns2 size={12} strokeWidth={1.7} />
              <span>
                vs {live.domain.toLowerCase() === 'google.com' ? 'cloudflare.com' : 'google.com'}
              </span>
            </button>
          )}
          {live.streaming && onCancelScan ? (
            <button
              type="button"
              className="btn btn-xs"
              onClick={onCancelScan}
              title="Stop live scan stream"
            >
              <Square size={11} strokeWidth={2} />
              <span>Stop</span>
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-xs"
              onClick={() => onRescanLive(live.domain)}
              disabled={live.streaming}
              title="Run a fresh live probe"
            >
              <RefreshCw size={12} strokeWidth={1.7} />
              <span>{report?.mode === 'demo' ? 'Scan Live Instead' : 'Re-Scan'}</span>
            </button>
          )}
        </div>
      </div>

      {live.error && (
        <div className="inline-error" role="alert">
          <span>{live.error}</span>
          <button
            type="button"
            className="btn btn-xs"
            onClick={() => onRescanLive(live.domain)}
          >
            Retry
          </button>
        </div>
      )}

      {/* ONE SUMMARY: grade + one sentence + results by area (replaces the stacked score panel and split card) */}
      <ReportOverview
        domain={live.domain}
        summary={summary}
        score={quantumScore}
        hasApex={Boolean(apex)}
        hasIllusion={illusion.hasIllusion}
        streaming={live.streaming}
        latestTelemetry={latestTelemetry ? latestTelemetry.message : null}
        daysRemaining={daysRemaining}
        subdomainsChecked={subdomains.length}
        hasEmailDns={Boolean(emailDns)}
        vendorsChecked={saasVendors.length}
        partial={Boolean(report?.partial)}
        onOpenTab={openTab}
        onJumpToFix={handleJumpToFix}
        onCompareWith={
          onCompareWith && report?.mode !== 'demo'
            ? (benchmark) => onCompareWith(live.domain, benchmark)
            : undefined
        }
      />

      {/* UNIFIED STICKY WORKSPACE TABS & COMPACT EXPORT BAR (single clean row on desktop) */}
      <div className="action-strip no-print" ref={actionStripRef}>
        <div className="tab-bar" role="tablist" aria-label="Report sections">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'fix_first'}
            className={`tab-btn${activeTab === 'fix_first' ? ' active' : ''}`}
            onClick={() => setActiveTab('fix_first')}
          >
            <span>{isSimple ? 'What to fix' : 'Fix First'}</span>
            <span className={`tab-count${remediations.length > 0 ? ' warn' : ''}`}>
              {remediations.length}
            </span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'tls'}
            className={`tab-btn${activeTab === 'tls' ? ' active' : ''}`}
            onClick={() => setActiveTab('tls')}
          >
            <span>{isSimple ? 'Web addresses' : 'TLS & Subdomains'}</span>
            <span className="tab-count">
              {isSimple
                ? outdatedEndpoints
                : allEndpoints.length > 0
                  ? `${pqcEndpoints}/${allEndpoints.length}`
                  : '0'}
            </span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'email'}
            className={`tab-btn${activeTab === 'email' ? ' active' : ''}`}
            onClick={() => setActiveTab('email')}
          >
            <span>{isSimple ? 'Email' : 'Email & DNSSEC'}</span>
            <span className="tab-count">{emailStatusLabel}</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'saas'}
            className={`tab-btn${activeTab === 'saas' ? ' active' : ''}`}
            onClick={() => setActiveTab('saas')}
          >
            <span>{isSimple ? 'Apps you use' : 'SaaS Vendors'}</span>
            <span className="tab-count">
              {isSimple
                ? summary.apps.outdated + summary.apps.stopgap
                : saasVendors.length > 0
                  ? `${pqcVendors}/${saasVendors.length}`
                  : '0'}
            </span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'local'}
            className={`tab-btn${activeTab === 'local' ? ' active' : ''}`}
            onClick={() => setActiveTab('local')}
          >
            <span>{isSimple ? 'Laptop and code' : 'Local & Repo'}</span>
            <span className="tab-count">
              {effectiveLocal
                ? effectiveLocal.codeFindings.length + effectiveLocal.sshKeys.length
                : '+'}
            </span>
          </button>
        </div>

        <div className="export-actions">
          <button
            type="button"
            className="btn btn-xs btn-primary"
            onClick={() => void handleCopyAgentPrompt()}
            disabled={!apex || live.streaming}
            title="Copy tailored Markdown fix instructions for Claude Code, Cursor, Codex, or Antigravity"
          >
            {agentCopied ? <Check size={12} strokeWidth={2} /> : <Bot size={12} strokeWidth={1.7} />}
            <span>{agentCopied ? 'Copied Prompt' : 'Copy AI Prompt'}</span>
          </button>

          <button type="button" className="btn btn-xs" onClick={() => window.print()}>
            <Printer size={12} strokeWidth={1.7} />
            <span>Print Brief</span>
          </button>

          <div className="export-dropdown" ref={exportMenuRef}>
            <button
              type="button"
              className="btn btn-xs"
              aria-haspopup="menu"
              aria-expanded={exportOpen}
              onClick={() => setExportOpen((o) => !o)}
            >
              <Download size={12} strokeWidth={1.7} />
              <span>{slackCopied ? 'Copied Slack' : badgeCopied ? 'Copied Badge' : 'Export'}</span>
              <ChevronDown size={12} strokeWidth={1.8} />
            </button>

            {exportOpen && (
              <div className="export-menu" role="menu">
                <button
                  type="button"
                  role="menuitem"
                  className="export-menu-item"
                  onClick={handleCopySlack}
                  disabled={!apex}
                >
                  {slackCopied ? <Check size={13} strokeWidth={1.8} /> : <Share2 size={13} strokeWidth={1.7} />}
                  <span>Copy Slack Summary</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="export-menu-item"
                  onClick={handleDownloadCbom}
                  disabled={!apex}
                >
                  <Download size={13} strokeWidth={1.7} />
                  <span>Download CBOM (CycloneDX 1.6)</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="export-menu-item"
                  onClick={handleCopyBadge}
                >
                  {badgeCopied ? <Check size={13} strokeWidth={1.8} /> : <Award size={13} strokeWidth={1.7} />}
                  <span>Copy Live SVG Badge</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Inline Live SVG Badge Preview when toggled */}
      {showBadgePreview && (
        <div className="panel no-print">
          <div className="panel-body" style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 12.5, fontWeight: 600 }}>Live SVG Trust Badge:</span>
              <img
                src={`/badge/${encodeURIComponent(live.domain)}.svg`}
                alt={`quantafeed live PQC badge for ${live.domain}`}
                height={22}
                style={{ display: 'block' }}
              />
              <code className="mono" style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>
                {buildBadgeMarkdown(live.domain, window.location.origin)}
              </code>
            </div>
            <button
              type="button"
              className="btn btn-xs"
              onClick={async () => {
                await copyToClipboard(buildBadgeMarkdown(live.domain, window.location.origin));
                setBadgeCopied(true);
                window.setTimeout(() => setBadgeCopied(false), 1600);
              }}
            >
              <Copy size={11} />
              <span>Copy README Markdown</span>
            </button>
          </div>
        </div>
      )}

      {/* ACTIVE WORKSPACE TAB CONTENT */}
      <div id="fix-playbook" role="tabpanel">
        {activeTab === 'fix_first' && (
          <div className="remediation-list">
            {exportReport && apex && (
              <FixPlaybookPanel
                report={exportReport}
                score={quantumScore}
                apex={apex}
                subdomains={subdomains}
                emailDns={emailDns}
                saasVendors={saasVendors}
                localAudit={effectiveLocal}
                streaming={live.streaming}
              />
            )}

            {remediations.length === 0 ? (
              live.streaming && (
                <div className="panel">
                  <div className="empty-state">
                    {isSimple
                      ? 'Checking your website, hidden pages, email, and apps for priority fixes…'
                      : 'Analyzing TLS 1.3 handshakes, DNSSEC, and SaaS vendors for priority fixes…'}
                  </div>
                </div>
              )
            ) : (
              remediations.map((rem) => (
                <DiffBlock key={rem.id} item={rem} domain={live.domain} />
              ))
            )}
          </div>
        )}

        {activeTab === 'tls' && (
          <>
            {isSimple && (
              <div className="tab-visual">
                <DoorMap
                  front={summary.front}
                  rooms={summary.rooms}
                  discovering={live.streaming && summary.rooms.length === 0}
                />
              </div>
            )}
            <SimpleDetails>
              <TlsSubdomainsTab apex={apex} subdomains={subdomains} streaming={live.streaming} />
            </SimpleDetails>
          </>
        )}

        {activeTab === 'email' && (
          <>
            {isSimple && emailStrip && emailStrip.segments.length > 0 && (
              <div className="tab-visual">
                <CheckTiles
                  segments={emailStrip.segments}
                  label="Email checks"
                  caption={`Email: ${emailStrip.count.toLowerCase()}`}
                />
              </div>
            )}
            <SimpleDetails>
              <EmailDnsTab emailDns={emailDns} streaming={live.streaming} />
            </SimpleDetails>
          </>
        )}

        {activeTab === 'saas' && (
          <>
            {isSimple && appsStrip && appsStrip.segments.length > 0 && (
              <div className="tab-visual">
                <CheckTiles
                  segments={appsStrip.segments}
                  label="Apps you use"
                  caption={`Apps you use: ${appsStrip.count}. Their servers, not yours.`}
                />
              </div>
            )}
            <SaasVendorsTab domain={live.domain} vendors={saasVendors} streaming={live.streaming} />
          </>
        )}

        {activeTab === 'local' && (
          <LocalRepoPanel
            audit={effectiveLocal}
            onAttachAudit={onAttachLocalAudit}
            onTriggerFileImport={onTriggerFileImport}
          />
        )}
      </div>

      {/* Print-Only Condensed Endpoint & Top Remediation Summary (when active tab isn't tls) */}
      {activeTab !== 'tls' && allEndpoints.length > 0 && (
        <div className="print-only" style={{ marginTop: 12 }}>
          <h3 style={{ fontSize: 13, marginBottom: 6 }}>Observed TLS Endpoints ({allEndpoints.length})</h3>
          <table className="metro-table">
            <thead>
              <tr>
                <th>Host</th>
                <th>Role</th>
                <th>Verdict</th>
                <th>Negotiated Group</th>
              </tr>
            </thead>
            <tbody>
              {allEndpoints.slice(0, 12).map((ep) => (
                <tr key={ep.host}>
                  <td className="mono">{ep.host}</td>
                  <td className="mono">{ep.role}</td>
                  <td>{VERDICT_META[ep.verdict].short}</td>
                  <td className="mono">
                    {ep.wire?.negotiatedGroup
                      ? `${ep.wire.negotiatedGroup.hex} ${ep.wire.negotiatedGroup.name}`
                      : ep.errorCode ?? '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
