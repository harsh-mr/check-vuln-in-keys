import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Award,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  Clock,
  Columns2,
  Copy,
  Download,
  Printer,
  RefreshCw,
  Share2,
  ShieldAlert,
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
  buildPlainEnglishTakeaway,
  computeQuantumScore,
  deriveLiveIllusion,
  getCnsa2DaysRemaining,
  isPqcProtected,
  type LiveScanProgress,
} from '../lib/verdict';
import { useAudience } from '../lib/audience';
import { DiffBlock } from './DiffBlock';
import { EmailDnsTab } from './EmailDnsTab';
import { FixPlaybookPanel } from './FixPlaybookPanel';
import { LocalRepoPanel } from './LocalRepoPanel';
import { SaasVendorsTab } from './SaasVendorsTab';
import { ScorePanel } from './ScorePanel';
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
  const plainTakeaway = buildPlainEnglishTakeaway(
    live.domain,
    illusion,
    apex,
    emailDns,
    saasVendors,
    effectiveLocal,
  );

  const allEndpoints = [...(apex ? [apex] : []), ...subdomains];
  const pqcEndpoints = allEndpoints.filter((e) => isPqcProtected(e.verdict)).length;
  const endpointPct = allEndpoints.length > 0 ? Math.round((pqcEndpoints / allEndpoints.length) * 100) : 0;
  const pqcVendors = saasVendors.filter((v) => isPqcProtected(v.verdict)).length;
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
    ? emailDns.dnssec.enabled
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
          {!live.streaming && apex && quantumScore.verified && (
            <span className="report-score-chip mono" data-tone={quantumScore.tone}>
              <strong>{quantumScore.grade}</strong>
              <span>{quantumScore.score}/100</span>
            </span>
          )}
          {live.streaming ? (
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
          ) : (
            <VerdictBadge verdict={illusion.surfaceVerdict} size="lg" />
          )}
          {report?.mode === 'demo' && (
            <span className="meta-pill accent-pill">OFFLINE SAMPLE</span>
          )}
          {live.streaming && <span className="meta-pill accent-pill">LIVE STREAM</span>}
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

      {/* QUANTUM SAFETY SCORE (0–100 SPOTLIGHT + GRADE LADDER + 4-FACTOR BREAKDOWN + BENCHMARK) */}
      <ScorePanel
        domain={live.domain}
        score={quantumScore}
        hasIllusion={illusion.hasIllusion}
        streaming={live.streaming}
        hasApex={Boolean(apex)}
        subdomainsChecked={subdomains.length}
        hasEmailDns={Boolean(emailDns)}
        vendorsChecked={saasVendors.length}
        partial={Boolean(report?.partial)}
        onJumpToFix={handleJumpToFix}
        onCompareWith={
          onCompareWith && report?.mode !== 'demo'
            ? (benchmark) => onCompareWith(live.domain, benchmark)
            : undefined
        }
      />

      {/* UNIFIED CDN ILLUSION SPLIT CARD (Front Door vs Real Surface + Exposure Bar + Calm Takeaway) */}
      <section className="illusion-banner" aria-label="CDN Illusion Front Door versus Full Company Surface">
        <div className="illusion-banner-head">
          <div
            className={`illusion-flag ${
              live.streaming
                ? 'scanning'
                : illusion.hasIllusion
                  ? 'gap'
                  : isPqcProtected(illusion.surfaceVerdict)
                    ? 'aligned'
                    : 'gap'
            }`}
          >
            {live.streaming ? (
              <>
                <span className="spinner" />
                <span>
                  {isSimple
                    ? 'CHECKING WEBSITE, SUBDOMAINS & CONNECTED APPS'
                    : 'PROBING LIVE CRYPTOGRAPHIC SURFACE'}
                </span>
              </>
            ) : illusion.hasIllusion ? (
              <>
                <ShieldAlert size={14} strokeWidth={1.9} />
                <span>
                  {isSimple
                    ? 'THE CDN ILLUSION · HOMEPAGE SAFE, INTERNAL SYSTEMS EXPOSED'
                    : 'THE CDN ILLUSION · EDGE-TO-SURFACE GAP DETECTED'}
                </span>
              </>
            ) : isPqcProtected(illusion.surfaceVerdict) ? (
              <>
                <CheckCircle2 size={14} strokeWidth={1.9} />
                <span>
                  {isSimple
                    ? 'PROTECTED · QUANTUM-SAFE ENCRYPTION ACTIVE'
                    : 'SURFACE ALIGNED · POST-QUANTUM PROTECTED'}
                </span>
              </>
            ) : (
              <>
                <AlertTriangle size={14} strokeWidth={1.9} />
                <span>
                  {isSimple
                    ? 'UPGRADE RECOMMENDED · OLDER ENCRYPTION DETECTED'
                    : 'POST-QUANTUM EXPOSURE DETECTED · NSA PP-26-4956'}
                </span>
              </>
            )}
          </div>

          <div className="cnsa-countdown">
            <Clock size={13} strokeWidth={1.7} />
            <span>{isSimple ? '2027 Milestone:' : 'CNSA 2.0 (Jan 1, 2027):'}</span>
            <strong className="tabular">{daysRemaining} DAYS</strong>
          </div>
        </div>

        <div className="illusion-split">
          {/* Left Pane: Front Door / Edge */}
          <div className="illusion-pane">
            <div className="illusion-pane-kicker">
              <span>{isSimple ? 'MAIN WEBSITE (FRONT DOOR)' : 'FRONT DOOR / EDGE SURFACE'}</span>
              {illusion.cdnDetected && (
                <span className="meta-pill">
                  {isSimple ? illusion.cdnDetected : `CDN: ${illusion.cdnDetected}`}
                </span>
              )}
            </div>
            <div className="illusion-pane-main">
              {live.streaming && !apex ? (
                <>
                  <span className="meta-pill">CHECKING…</span>
                  <span className="illusion-pane-label">
                    {isSimple ? 'Testing main website lock…' : 'Negotiating TLS 1.3 handshake…'}
                  </span>
                </>
              ) : (
                <>
                  <VerdictBadge verdict={illusion.edgeVerdict} size="lg" />
                  <span className="illusion-pane-label">
                    {apex?.wire?.negotiatedGroup
                      ? apex.wire.negotiatedGroup.name
                      : isSimple
                        ? VERDICT_META[illusion.edgeVerdict].simpleHeadline
                        : VERDICT_META[illusion.edgeVerdict].plain}
                  </span>
                  {!isSimple && apex?.wire?.negotiatedGroup && (
                    <span className="meta-pill">{apex.wire.negotiatedGroup.hex}</span>
                  )}
                </>
              )}
            </div>
            <p className="illusion-pane-detail">
              {live.streaming && !apex
                ? isSimple
                  ? `Connecting to ${live.domain} to check quantum-safe encryption…`
                  : `Sending raw TLS 1.3 RFC 10024 ClientHello to ${live.domain}:443…`
                : isSimple
                  ? VERDICT_META[illusion.edgeVerdict].simpleExplain
                  : apex
                    ? apex.summary
                    : `Unable to probe ${live.domain}:443.`}
            </p>
          </div>

          {/* Center Hairline Divider */}
          <div className="illusion-divider" aria-hidden="true">
            <span className="illusion-vs">VS</span>
          </div>

          {/* Right Pane: Full Company Surface */}
          <div className="illusion-pane">
            <div className="illusion-pane-kicker">
              <span>{isSimple ? 'OWN WEB ADDRESSES' : 'OWN INFRASTRUCTURE SURFACE'}</span>
              <span className="mono illusion-pane-count">
                {live.streaming
                  ? `SCANNING (${subdomains.length} FOUND)`
                  : illusion.exposedEndpoints > 0
                    ? `${illusion.exposedEndpoints} ${isSimple ? 'OLDER' : 'EXPOSED'}${
                        illusion.exposedVendors > 0 ? ` · ${illusion.exposedVendors} 3P` : ''
                      }`
                    : illusion.exposedVendors > 0
                      ? `0 OWN · ${illusion.exposedVendors} 3P NOTE`
                      : '0 EXPOSED'}
              </span>
            </div>
            <div className="illusion-pane-main">
              {live.streaming ? (
                <>
                  <span className="meta-pill">DISCOVERING…</span>
                  <span className="illusion-pane-label">
                    {isSimple ? 'Checking subdomains & connected apps…' : 'Enumerating subdomains & SaaS stack…'}
                  </span>
                </>
              ) : (
                <>
                  <VerdictBadge verdict={illusion.surfaceVerdict} size="lg" />
                  <span className="illusion-pane-label">
                    {isSimple
                      ? VERDICT_META[illusion.surfaceVerdict].simpleHeadline
                      : VERDICT_META[illusion.surfaceVerdict].plain}
                  </span>
                </>
              )}
            </div>

            {!live.streaming && allEndpoints.length > 0 && (
              <div className="surface-meter" aria-label={`${pqcEndpoints} of ${allEndpoints.length} checked addresses quantum-safe`}>
                <div className="surface-meter-track">
                  <div
                    className="surface-meter-fill"
                    style={{
                      width: `${endpointPct}%`,
                      background:
                        endpointPct >= 85
                          ? 'var(--status-cnsa2-fg)'
                          : endpointPct >= 50
                            ? 'var(--status-interim-fg)'
                            : 'var(--status-exposed-fg)',
                    }}
                  />
                </div>
                <span className="surface-meter-label mono">
                  {pqcEndpoints}/{allEndpoints.length} addresses PQC
                  {saasVendors.length > 0 ? ` · ${pqcVendors}/${saasVendors.length} apps` : ''}
                  {effectiveLocal ? ` · ${effectiveLocal.codeFindings.length} local findings` : ''}
                </span>
              </div>
            )}

            <p className="illusion-pane-detail">
              {live.streaming
                ? isSimple
                  ? `Scanning hidden subdomains (api, auth, mail) and third-party services for ${live.domain}…`
                  : `Running parallel CT subdomain discovery, DNSSEC/DKIM, and SaaS vendor probes for ${live.domain}…`
                : isSimple
                  ? plainTakeaway.headline
                  : illusion.headline}
            </p>
          </div>
        </div>

        {/* Concise Reassurance Footer in Simple Mode (settled after scan finishes) */}
        {isSimple && apex && !live.streaming && (
          <div className="illusion-reassurance">
            <span>{plainTakeaway.reassurance}</span>
          </div>
        )}

        {live.streaming && (
          <div className="telemetry-bar" aria-live="polite">
            <div className="telemetry-left">
              <span className="spinner" />
              <span className="telemetry-msg">
                {latestTelemetry
                  ? `[${latestTelemetry.ts.slice(11, 19)}] ${latestTelemetry.message}`
                  : `Streaming live checks for ${live.domain}…`}
              </span>
            </div>
            <span className="mono">{live.telemetry.length} events</span>
          </div>
        )}
      </section>

      {/* UNIFIED STICKY WORKSPACE TABS & COMPACT EXPORT BAR (single clean row on desktop) */}
      <div className="action-strip no-print">
        <div className="tab-bar" role="tablist" aria-label="Report sections">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'fix_first'}
            className={`tab-btn${activeTab === 'fix_first' ? ' active' : ''}`}
            onClick={() => setActiveTab('fix_first')}
          >
            <span>{isSimple ? 'What To Fix First' : 'Fix First'}</span>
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
            <span>{isSimple ? 'Websites' : 'TLS & Subdomains'}</span>
            <span className="tab-count">
              {allEndpoints.length > 0 ? `${pqcEndpoints}/${allEndpoints.length}` : '0'}
            </span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'email'}
            className={`tab-btn${activeTab === 'email' ? ' active' : ''}`}
            onClick={() => setActiveTab('email')}
          >
            <span>{isSimple ? 'Email & DNS' : 'Email & DNSSEC'}</span>
            <span className="tab-count">{emailStatusLabel}</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'saas'}
            className={`tab-btn${activeTab === 'saas' ? ' active' : ''}`}
            onClick={() => setActiveTab('saas')}
          >
            <span>{isSimple ? 'Connected Apps' : 'SaaS Vendors'}</span>
            <span className="tab-count">
              {saasVendors.length > 0 ? `${pqcVendors}/${saasVendors.length}` : '0'}
            </span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'local'}
            className={`tab-btn${activeTab === 'local' ? ' active' : ''}`}
            onClick={() => setActiveTab('local')}
          >
            <span>{isSimple ? 'Laptop & Code' : 'Local & Repo'}</span>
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
                    Analyzing TLS 1.3 handshakes, DNSSEC, and SaaS vendors for priority fixes…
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
          <TlsSubdomainsTab apex={apex} subdomains={subdomains} streaming={live.streaming} />
        )}

        {activeTab === 'email' && (
          <EmailDnsTab emailDns={emailDns} streaming={live.streaming} />
        )}

        {activeTab === 'saas' && (
          <SaasVendorsTab domain={live.domain} vendors={saasVendors} streaming={live.streaming} />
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
