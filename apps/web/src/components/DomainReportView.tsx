import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Award,
  BookmarkCheck,
  Check,
  ChevronDown,
  Columns2,
  Copy,
  Download,
  Printer,
  RefreshCw,
  Share2,
  ShieldCheck,
  Square,
} from 'lucide-react';
import {
  computeProofDiff,
  extractBaselineSnapshot,
  type BaselineSnapshot,
  type ExposureReport,
  type LocalAndRepoAudit,
  type RemediationDiff,
} from '@quantafeed/core/browser';
import {
  clearBaselineForDomain,
  loadBaselineForDomain,
  readBaselineFromUrl,
  saveBaselineForDomain,
} from '../lib/baseline-store';
import {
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
  type LiveScanProgress,
} from '../lib/verdict';
import { useAudience } from '../lib/audience';
import { buildReportSummary } from '../lib/report-summary';
import { buildFixChecklist, buildScanModel } from '../lib/scan-model';
import { BadgeEmbedCard } from './BadgeEmbedCard';
import { EmailDnsTab } from './EmailDnsTab';
import { FixPlanView } from './FixPlanView';
import { LocalRepoPanel } from './LocalRepoPanel';
import { LoginTokensTab } from './LoginTokensTab';
import { ProofDiffCard } from './ProofDiffCard';
import { ReportOverview } from './ReportOverview';
import { SaasVendorsTab } from './SaasVendorsTab';
import type { ScanTab } from './Sidebar';
import { TlsSubdomainsTab } from './TlsSubdomainsTab';

interface DomainReportViewProps {
  live: LiveScanProgress;
  activeTab: ScanTab;
  localAudit: LocalAndRepoAudit | null;
  onSelectTab: (tab: ScanTab) => void;
  onAttachLocalAudit: (audit: LocalAndRepoAudit) => void;
  onTriggerFileImport: () => void;
  onRescanLive: (domain: string) => void;
  onCancelScan?: () => void;
  onCompareWith?: (domainA: string, domainB: string) => void;
  onNavigatePath?: (path: string) => void;
}

export function collectRemediations(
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
    live.identity?.remediations.forEach(push);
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

function formatScannedAgo(iso?: string): string {
  if (!iso) return 'Just now';
  const diffSec = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (diffSec < 60) return 'Scanned just now';
  const mins = Math.round(diffSec / 60);
  if (mins < 60) return `Scanned ${mins} min ago`;
  return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

export function DomainReportView({
  live,
  activeTab,
  localAudit,
  onSelectTab,
  onAttachLocalAudit,
  onTriggerFileImport,
  onRescanLive,
  onCancelScan,
  onCompareWith,
  onNavigatePath,
}: DomainReportViewProps) {
  const { isSimple } = useAudience();
  const [slackCopied, setSlackCopied] = useState(false);
  const [badgeCopied, setBadgeCopied] = useState(false);
  const [showBadgePreview, setShowBadgePreview] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [savedBaseline, setSavedBaseline] = useState<{
    snapshot: BaselineSnapshot;
    fromUrlToken: boolean;
  } | null>(null);
  const [baselineJustSaved, setBaselineJustSaved] = useState(false);
  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const domainLower = live.domain.toLowerCase();
    const urlSnap = readBaselineFromUrl();
    if (urlSnap && urlSnap.domain.toLowerCase() === domainLower) {
      setSavedBaseline({ snapshot: urlSnap, fromUrlToken: true });
      return;
    }
    const localSnap = loadBaselineForDomain(domainLower);
    setSavedBaseline(localSnap ? { snapshot: localSnap, fromUrlToken: false } : null);
  }, [live.domain]);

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

  const apex = report?.apex ?? live.apex;
  const subdomains = report?.subdomains ?? live.subdomains;
  const emailDns = report?.emailDns ?? live.emailDns;
  const saasVendors = report?.saasVendors ?? live.saasVendors;
  const identity = report?.identity ?? live.identity;

  const remediations = useMemo(
    () => collectRemediations(live, effectiveLocal),
    [live, effectiveLocal],
  );

  const quantumScore = useMemo(
    () => computeQuantumScore(apex, subdomains, emailDns, saasVendors, effectiveLocal),
    [apex, subdomains, emailDns, saasVendors, effectiveLocal],
  );

  const summary = useMemo(
    () =>
      buildReportSummary({
        domain: live.domain,
        streaming: live.streaming,
        isSimple,
        apex,
        subdomains,
        emailDns,
        saasVendors,
        identity,
        localAudit: effectiveLocal,
      }),
    [live.domain, live.streaming, isSimple, apex, subdomains, emailDns, saasVendors, identity, effectiveLocal],
  );

  const scanModel = useMemo(
    () =>
      buildScanModel({
        domain: live.domain,
        apex,
        subdomains,
        emailDns,
        saasVendors,
        identity,
        localAudit: effectiveLocal,
      }),
    [live.domain, apex, subdomains, emailDns, saasVendors, identity, effectiveLocal],
  );

  const checklist = useMemo(
    () => buildFixChecklist(remediations, live.domain, quantumScore, isSimple),
    [remediations, live.domain, quantumScore, isSimple],
  );

  const allEndpoints = [...(apex ? [apex] : []), ...subdomains];
  const latestTelemetry =
    live.telemetry.length > 0 ? live.telemetry[live.telemetry.length - 1] : null;

  const exportReport: ExposureReport | null = report
    ? report
    : apex
      ? {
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
          ...(identity ? { identity } : {}),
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
        }
      : null;

  const currentSnapshot = useMemo(
    () =>
      exportReport && !live.streaming
        ? extractBaselineSnapshot(exportReport, quantumScore.score, quantumScore.grade)
        : null,
    [exportReport, live.streaming, quantumScore.score, quantumScore.grade],
  );

  const proofDiff = useMemo(
    () =>
      savedBaseline && currentSnapshot
        ? computeProofDiff(savedBaseline.snapshot, currentSnapshot)
        : null,
    [savedBaseline, currentSnapshot],
  );

  const handleSaveBaseline = () => {
    if (!currentSnapshot) return;
    saveBaselineForDomain(currentSnapshot);
    setSavedBaseline({ snapshot: currentSnapshot, fromUrlToken: false });
    setBaselineJustSaved(true);
    window.setTimeout(() => setBaselineJustSaved(false), 1800);
  };

  const handleClearBaseline = () => {
    clearBaselineForDomain(live.domain);
    setSavedBaseline(null);
  };

  const handleCopySlack = async () => {
    if (!exportReport) return;
    if (await copyToClipboard(buildSlackSummary(exportReport, effectiveLocal))) {
      setSlackCopied(true);
      window.setTimeout(() => setSlackCopied(false), 1800);
    }
    setExportOpen(false);
  };

  const handleDownloadCbom = () => {
    if (!exportReport) return;
    downloadJson(
      `quantafeed-cbom-${live.domain}.cdx.json`,
      buildCycloneDxCbom(exportReport, effectiveLocal),
    );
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

  const areaHeading: Record<Exclude<ScanTab, 'overview' | 'fix_plan'>, { title: string; sub: string }> = {
    tls: {
      title: 'Website',
      sub: isSimple
        ? 'Your homepage and every page behind it.'
        : 'Your domain and the addresses behind it.',
    },
    email: {
      title: 'Email',
      sub: isSimple
        ? `Email protection and domain settings for ${live.domain}.`
        : `Signing keys and mail transport for ${live.domain}.`,
    },
    login: {
      title: 'Logins',
      sub: isSimple
        ? `The keys ${live.domain} uses to sign people in.`
        : `Login-token signing keys published through OIDC / OAuth JWKS for ${live.domain}.`,
    },
    saas: {
      title: 'Apps you use',
      sub: 'Services your domain points to. Their servers, not yours.',
    },
    local: {
      title: 'Code & keys',
      sub: 'Configs, code and SSH keys from your repo and laptop.',
    },
  };

  return (
    <div className="report-stage">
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

      <nav className="qf-mobile-subtabs no-print" aria-label="Scan report sections">
        {(
          [
            { id: 'overview' as const, label: 'Overview' },
            { id: 'tls' as const, label: 'Website', badge: scanModel.areaStats.website.exposed },
            { id: 'email' as const, label: 'Email', badge: scanModel.areaStats.email.exposed },
            { id: 'login' as const, label: 'Logins', badge: scanModel.areaStats.login.exposed },
            { id: 'saas' as const, label: 'Apps', badge: scanModel.areaStats.apps.exposed },
            { id: 'local' as const, label: 'Code', badge: scanModel.areaStats.code.exposed },
            { id: 'fix_plan' as const, label: 'Fix plan' },
          ]
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={`qf-mobile-subtab${activeTab === tab.id ? ' active' : ''}`}
            aria-current={activeTab === tab.id ? 'page' : undefined}
            onClick={() => onSelectTab(tab.id)}
          >
            <span>{tab.label}</span>
            {typeof tab.badge === 'number' && tab.badge > 0 && (
              <span className="qf-mobile-subtab-badge tabular">{tab.badge}</span>
            )}
          </button>
        ))}
      </nav>

      {/* Page Header (matches Overview.png & AreaPage mockups; Fix plan renders its own header) */}
      {activeTab !== 'fix_plan' && (
        <div className="page-header-row no-print">
          <div>
            <div className="page-h1-wrap">
              <h1 className="page-h1">
                {activeTab === 'overview' ? live.domain : areaHeading[activeTab].title}
              </h1>
              {report?.mode === 'demo' && (
                <span className="qf-sample-tag">Sample</span>
              )}
              {live.streaming && (
                <span className="qf-live-tag">
                  <span className="spinner" />
                  <span>Scanning…</span>
                </span>
              )}
            </div>
            <p className="page-sub">
              {activeTab === 'overview'
                ? isSimple
                  ? 'Quantum safety across your website, email, apps, and code.'
                  : 'Quantum exposure across your website, email, apps and code.'
                : areaHeading[activeTab].sub}
            </p>
          </div>

          <div className="page-header-actions">
            {activeTab !== 'overview' && (
              <span className="domain-chip mono">{live.domain}</span>
            )}

            {activeTab === 'overview' && (
              <>
                {live.streaming && onCancelScan ? (
                  <button type="button" className="qf-pill-btn" onClick={onCancelScan}>
                    <Square size={11} strokeWidth={2} />
                    <span>Stop</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="qf-pill-btn"
                    onClick={() => onRescanLive(live.domain)}
                    disabled={live.streaming}
                    title="Run a fresh live scan"
                  >
                    <RefreshCw size={12} strokeWidth={1.7} />
                    <span>
                      {report?.mode === 'demo'
                        ? 'Scan live'
                        : formatScannedAgo(report?.scannedAt)}
                    </span>
                  </button>
                )}

                {!savedBaseline && currentSnapshot && (
                  <button
                    type="button"
                    className="qf-pill-btn"
                    onClick={handleSaveBaseline}
                    title="Save this scan locally as your Before baseline to prove upgrades after switching"
                  >
                    {baselineJustSaved ? (
                      <Check size={12} strokeWidth={2} />
                    ) : (
                      <BookmarkCheck size={12} strokeWidth={1.7} />
                    )}
                    <span>{baselineJustSaved ? 'Baseline saved' : 'Save baseline'}</span>
                  </button>
                )}

                {onNavigatePath && (
                  <button
                    type="button"
                    className="qf-pill-btn"
                    onClick={() =>
                      onNavigatePath(`/verify?tab=tls&prod=${encodeURIComponent(live.domain)}`)
                    }
                    title="Verify staging TLS, new DKIM selector, or JWKS rollover before switching prod"
                  >
                    <ShieldCheck size={12} strokeWidth={1.7} />
                    <span>Verify cutover</span>
                  </button>
                )}

                {onCompareWith && (
                  <button
                    type="button"
                    className="qf-pill-btn"
                    onClick={() =>
                      onCompareWith(
                        live.domain,
                        live.domain.toLowerCase() === 'cloudflare.com' ? 'google.com' : 'cloudflare.com',
                      )
                    }
                  >
                    <Columns2 size={12} strokeWidth={1.7} />
                    <span>Compare</span>
                  </button>
                )}

                <div className="export-dropdown" ref={exportMenuRef}>
                  <button
                    type="button"
                    className="qf-pill-btn"
                    aria-haspopup="menu"
                    aria-expanded={exportOpen}
                    onClick={() => setExportOpen((o) => !o)}
                  >
                    <Download size={12} strokeWidth={1.7} />
                    <span>{slackCopied ? 'Copied' : badgeCopied ? 'Copied' : 'Export'}</span>
                    <ChevronDown size={12} strokeWidth={1.8} />
                  </button>

                  {exportOpen && (
                    <div className="export-menu" role="menu">
                      <button
                        type="button"
                        role="menuitem"
                        className="export-menu-item"
                        onClick={() => {
                          setExportOpen(false);
                          window.print();
                        }}
                      >
                        <Printer size={13} strokeWidth={1.7} />
                        <span>Print 1-Page Brief</span>
                      </button>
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
                        <span>Download CBOM (CycloneDX)</span>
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
              </>
            )}
          </div>
        </div>
      )}

      {live.error && (
        <div className="inline-error" role="alert">
          <span>{live.error}</span>
          <button type="button" className="btn btn-xs" onClick={() => onRescanLive(live.domain)}>
            Retry
          </button>
        </div>
      )}

      {/* Inline Live SVG Badge Preview when toggled */}
      {showBadgePreview && (
        <div className="qf-card-panel no-print" style={{ padding: '12px 16px', display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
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
            className="qf-pill-btn sm"
            onClick={async () => {
              await copyToClipboard(buildBadgeMarkdown(live.domain, window.location.origin));
              setBadgeCopied(true);
              window.setTimeout(() => setBadgeCopied(false), 1600);
            }}
          >
            <Copy size={11} />
            <span>Copy Markdown</span>
          </button>
        </div>
      )}

      {/* ACTIVE SCAN PAGE */}
      {activeTab === 'overview' && (
        <>
          {savedBaseline && proofDiff && (
            <ProofDiffCard
              baseline={savedBaseline.snapshot}
              diff={proofDiff}
              fromUrlToken={savedBaseline.fromUrlToken}
              streaming={live.streaming}
              onRescan={() => onRescanLive(live.domain)}
              onUpdateBaseline={handleSaveBaseline}
              onClearBaseline={handleClearBaseline}
            />
          )}
          <ReportOverview
            domain={live.domain}
            summary={summary}
            score={quantumScore}
            model={scanModel}
            topFixes={checklist.slice(0, 3)}
            totalFixCount={checklist.length}
            hasApex={Boolean(apex)}
            hasIllusion={illusion.hasIllusion}
            streaming={live.streaming}
            latestTelemetry={latestTelemetry ? latestTelemetry.message : null}
            subdomainsChecked={subdomains.length}
            hasEmailDns={Boolean(emailDns)}
            vendorsChecked={saasVendors.length}
            partial={Boolean(report?.partial)}
            onSelectTab={onSelectTab}
            onCompareWith={
              onCompareWith
                ? (benchmark) => onCompareWith(live.domain, benchmark)
                : undefined
            }
            onOpenNetwork={onNavigatePath ? () => onNavigatePath('/network') : undefined}
          />
          {!live.streaming && Boolean(apex) && <BadgeEmbedCard domain={live.domain} />}
        </>
      )}

      {activeTab === 'tls' && (
        <TlsSubdomainsTab
          domain={live.domain}
          apex={apex}
          subdomains={subdomains}
          streaming={live.streaming}
        />
      )}

      {activeTab === 'email' && (
        <EmailDnsTab emailDns={emailDns} streaming={live.streaming} />
      )}

      {activeTab === 'login' && (
        <LoginTokensTab
          domain={live.domain}
          identity={identity}
          streaming={live.streaming}
          onNavigatePath={onNavigatePath}
        />
      )}

      {activeTab === 'saas' && (
        <SaasVendorsTab
          domain={live.domain}
          vendors={saasVendors}
          streaming={live.streaming}
        />
      )}

      {activeTab === 'local' && (
        <LocalRepoPanel
          audit={effectiveLocal}
          onAttachAudit={onAttachLocalAudit}
          onTriggerFileImport={onTriggerFileImport}
        />
      )}

      {activeTab === 'fix_plan' && (
        <FixPlanView
          domain={live.domain}
          report={exportReport}
          score={quantumScore}
          apex={apex}
          subdomains={subdomains}
          emailDns={emailDns}
          saasVendors={saasVendors}
          localAudit={effectiveLocal}
          checklist={checklist}
          streaming={live.streaming}
          onOpenFixGuide={onNavigatePath}
        />
      )}

      {/* Print-Only Condensed Endpoint Table */}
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
