import { Fragment, useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Cpu,
  Download,
  FolderGit2,
  GitBranch,
  RefreshCw,
  Upload,
  Wrench,
} from 'lucide-react';
import {
  buildGithubActionWorkflowYaml,
  createRepoBaseline,
  type LocalAndRepoAudit,
  type RemediationDiff,
} from '@quantafeed/core/browser';
import {
  fetchGithubRepoAudit,
  generateSyncCode,
  subscribeSyncStream,
} from '../lib/api';
import { useAudience } from '../lib/audience';
import {
  buildLocalAuditAgentPrompt,
  copyToClipboard,
  downloadJson,
} from '../lib/exporters';
import { statusLabel, verdictToTone } from '../lib/scan-model';
import { AreaSummaryCard, type SummaryBarRow, type SummaryTone } from './AreaSummaryCard';
import { DiffBlock } from './DiffBlock';
import { CopyButton } from './VerdictBadge';

interface LocalRepoPanelProps {
  audit: LocalAndRepoAudit | null;
  onAttachAudit: (audit: LocalAndRepoAudit) => void;
  onTriggerFileImport: () => void;
  standalone?: boolean;
}

interface UnifiedCodeRow {
  id: string;
  file: string;
  simpleLabel: string;
  now: string;
  simpleNow: string;
  changeTo: string;
  simpleChangeTo: string;
  type: string;
  tone: SummaryTone;
  statusOverride?: string;
  message: string;
  snippet?: string;
  remediation?: RemediationDiff;
}

function friendlyCategory(cat: string): string {
  const c = cat.toLowerCase();
  if (c === 'compatibility') return 'Upgrade risk';
  if (c.includes('terraform') || c.includes('aws') || c.includes('cloud')) return 'Terraform';
  if (c.includes('vpn') || c.includes('wireguard')) return 'VPN';
  if (c.includes('ssh')) return 'SSH';
  if (c.includes('tls') || c.includes('nginx') || c.includes('caddy') || c.includes('server')) return 'Server config';
  if (c.includes('jwt') || c.includes('code') || c.includes('app') || c.includes('crypto')) return 'App code';
  return 'Server config';
}

function inferChangeTarget(alg: string, message: string, category?: string): string {
  const hay = `${alg} ${message}`.toLowerCase();
  if (category === 'compatibility') {
    if (/mbedtls|wolfssl|buffer|record/.test(hay)) return 'Raise to 16 KB';
    if (/fp_max_bits/.test(hay)) return 'Raise to 8192';
    if (/large_client_header_buffers/.test(hay)) return '4 16k';
    if (/time_t|2038|timestamp|epoch/.test(hay)) return '64-bit time / BIGINT';
    return 'TEXT / BYTEA';
  }
  if (/alb|elb|terraform/.test(hay)) return 'ALB PQ 2025-09';
  if (/es256|rs256|jwt/.test(hay)) return 'ES384';
  if (/psk|wireguard/.test(hay)) return 'PresharedKey';
  if (/ssh|curve25519/.test(hay)) return 'mlkem768x25519';
  return 'X25519MLKEM768';
}

export function LocalRepoPanel({
  audit,
  onAttachAudit,
  onTriggerFileImport,
  standalone = false,
}: LocalRepoPanelProps) {
  const { isSimple } = useAudience();
  const [syncCode, setSyncCode] = useState<string>(() => generateSyncCode());
  const [syncState, setSyncState] = useState<'listening' | 'received' | 'offline'>('listening');
  const [repoInput, setRepoInput] = useState('');
  const [repoLoading, setRepoLoading] = useState(false);
  const [repoError, setRepoError] = useState<string | null>(null);
  const [showBridge, setShowBridge] = useState(!audit);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [cliCopied, setCliCopied] = useState(false);
  const [showCiWorkflow, setShowCiWorkflow] = useState(false);

  const workflowYaml = buildGithubActionWorkflowYaml();

  useEffect(() => {
    if (audit) setShowBridge(false);
  }, [audit]);

  useEffect(() => {
    if (!showBridge) return;
    setSyncState('listening');
    const unsubscribe = subscribeSyncStream(
      syncCode,
      (incoming) => {
        setSyncState('received');
        onAttachAudit(incoming);
      },
      () => setSyncState('offline'),
    );
    return unsubscribe;
  }, [syncCode, showBridge, onAttachAudit]);

  const handleRepoSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const target = repoInput.trim();
    if (!target) return;
    setRepoLoading(true);
    setRepoError(null);
    try {
      const result = await fetchGithubRepoAudit(target);
      onAttachAudit(result);
    } catch (err) {
      setRepoError(err instanceof Error ? err.message : 'Failed to scan GitHub repository');
    } finally {
      setRepoLoading(false);
    }
  };

  const syncCommand = `npx quantafeed-pqc-scan --sync ${syncCode}`;
  const localCmd = 'npx quantafeed-pqc-scan';

  // Build unified Findings rows (codeFindings + sshKeys) matching Code & keys.png
  const rows: UnifiedCodeRow[] = [];
  if (audit) {
    for (const cf of audit.codeFindings) {
      const isCompat = cf.category === 'compatibility';
      const tone: SummaryTone = isCompat ? 'warn' : verdictToTone(cf.verdict);
      const shortFile = cf.file.split('/').slice(-1)[0] ?? cf.file;
      const type = friendlyCategory(cf.category);
      const change = inferChangeTarget(cf.algorithm, cf.message, cf.category);
      rows.push({
        id: `${cf.id}-${cf.file}-${cf.line}`,
        file: `${shortFile}:${cf.line}`,
        simpleLabel: isCompat ? `Watch out (${shortFile})` : `${type} (${shortFile})`,
        now: cf.algorithm,
        simpleNow: isCompat ? 'Size / ABI limit' : tone === 'bad' ? 'Older setting' : 'Interim setting',
        changeTo: change,
        simpleChangeTo: isCompat ? 'Widen before upgrade' : 'Quantum-safe',
        type,
        tone,
        ...(isCompat ? { statusOverride: isSimple ? 'Watch out' : 'Upgrade risk' } : {}),
        message: cf.message,
        snippet: cf.snippet,
        remediation: cf.remediation,
      });
    }
    for (const k of audit.sshKeys) {
      const isPrivate = k.source === 'private_unread';
      const tone: SummaryTone = isPrivate ? 'unknown' : verdictToTone(k.verdict);
      rows.push({
        id: `ssh-${k.file}-${k.source}`,
        file: k.file,
        simpleLabel: isPrivate ? 'Private SSH key' : 'SSH config / key',
        now: isPrivate ? 'private' : k.keyType,
        simpleNow: isPrivate ? 'Private (never read)' : tone === 'bad' ? 'Older key' : 'Modern key',
        changeTo: isPrivate || tone === 'good' ? '' : 'mlkem768x25519',
        simpleChangeTo: isPrivate || tone === 'good' ? '' : 'Modern SSH',
        type: 'SSH',
        tone,
        message: k.note,
        remediation: k.remediation,
      });
    }
  }

  const toneOrder: Record<SummaryTone, number> = { bad: 0, warn: 1, unknown: 2, good: 3 };
  const sortedRows = [...rows].sort((a, b) => toneOrder[a.tone] - toneOrder[b.tone]);
  const outdatedCount = rows.filter((r) => r.tone === 'bad').length;
  const unitTones = sortedRows.map((r) => r.tone);

  // Findings by type breakdown bars
  const typeCounts = new Map<string, number>();
  for (const r of rows) {
    const bucket = r.type === 'Terraform' ? 'Server config' : r.type;
    typeCounts.set(bucket, (typeCounts.get(bucket) ?? 0) + 1);
  }
  const typeBars: SummaryBarRow[] = Array.from(typeCounts.entries()).map(([label, count]) => ({
    key: label,
    label,
    pct: rows.length > 0 ? Math.round((count / rows.length) * 100) : 0,
    tone: label === 'Upgrade risk' ? 'warn' : 'bad',
  }));

  const hardwareItems = (audit?.hardware ?? []).filter((h) => h.detected || h.status === 'permission_denied');

  const handleCopyLocal = async () => {
    if (await copyToClipboard(localCmd)) {
      setCliCopied(true);
      window.setTimeout(() => setCliCopied(false), 1600);
    }
  };

  return (
    <div className="area-page-stack">
      {audit && (
        <>
          <AreaSummaryCard
            leftTitle={isSimple ? 'Code & key items to update' : 'Outdated findings'}
            leftSubtitle={
              isSimple
                ? 'Settings and keys found in your own files.'
                : 'Lines to change in your own code.'
            }
            metricNum={outdatedCount}
            metricTotal={rows.length}
            iconKind="code"
            unitTones={unitTones}
            rightTitle="Findings by type"
            rightSubtitle="Share of all findings."
            bars={typeBars}
          />

          {hardwareItems.length > 0 && (
            <section className="qf-compat-card" aria-label="Hardware and platform capabilities">
              <div className="qf-compat-head">
                <div>
                  <h2 className="qf-compat-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
                    <Cpu size={15} strokeWidth={1.8} />
                    <span>
                      {isSimple
                        ? 'Hardware & security-key limits (advisory)'
                        : 'Hardware & platform capabilities (TPM, YubiKey/PIV, PKCS#11, time_t)'}
                    </span>
                  </h2>
                  <p className="qf-compat-sub">
                    {isSimple
                      ? 'Hardware chips and security keys often cap key sizes. These notes never fail your security score.'
                      : 'Non-blocking local hardware checks — verifies what TPMs, YubiKeys, HSMs, and host time_t can safely support before rotating keys.'}
                  </p>
                </div>
              </div>

              <div className="table-scroll">
                <table className="qf-clean-table">
                  <thead>
                    <tr>
                      <th>Hardware</th>
                      <th>Status</th>
                      <th>Capabilities</th>
                      <th>Notes / Watch out for</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hardwareItems.map((hw) => {
                      const hwTone: SummaryTone =
                        hw.status === 'ready'
                          ? 'good'
                          : hw.status === 'limited'
                            ? 'warn'
                            : 'unknown';
                      return (
                        <tr key={`${hw.component}-${hw.label}`}>
                          <td>
                            <div className="cell-primary-stack">
                              <span className="cell-strong">{hw.label}</span>
                              {hw.firmware && (
                                <span className="cell-sub mono">fw {hw.firmware}</span>
                              )}
                            </div>
                          </td>
                          <td>
                            <span className={`qf-status-pill is-${hwTone}`}>
                              {hw.status === 'ready'
                                ? 'Ready'
                                : hw.status === 'limited'
                                  ? 'Classical cap'
                                  : hw.status === 'permission_denied'
                                    ? 'No access'
                                    : 'Not found'}
                            </span>
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {hw.supportedAlgorithms.length > 0
                              ? hw.supportedAlgorithms.join(', ')
                              : '—'}
                          </td>
                          <td style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                            <div>{hw.summary}</div>
                            {hw.watchOutFor && (
                              <div className="fix-row-watchout" style={{ marginTop: 4 }}>
                                <AlertTriangle size={11} strokeWidth={2} aria-hidden="true" />
                                <span>
                                  <strong>Watch out for:</strong> {hw.watchOutFor}
                                </span>
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <section className="qf-table-card" aria-label="Code and key findings">
            <div className="qf-table-card-head">
              <h2 className="qf-table-card-title">Findings</h2>
              <div className="qf-table-card-meta no-print">
                <span className="cell-muted mono">{audit.filesScanned} files scanned</span>
                {sortedRows.length > 0 && (
                  <CopyButton
                    text={buildLocalAuditAgentPrompt(audit)}
                    label="Copy AI prompt"
                    copiedLabel="Copied prompt"
                    className="qf-pill-btn sm strong"
                  />
                )}
                {!standalone && (
                  <button
                    type="button"
                    className="qf-pill-btn sm"
                    onClick={() => setShowBridge((v) => !v)}
                  >
                    {showBridge ? 'Hide attach options' : 'Attach repo / JSON'}
                  </button>
                )}
              </div>
            </div>

            {sortedRows.length === 0 ? (
              <div className="clean-empty-state">
                No outdated encryption configs or keys found across {audit.filesScanned} scanned files.
              </div>
            ) : (
              <div className="table-scroll">
                <table className="qf-clean-table">
                  <thead>
                    <tr>
                      <th>{isSimple ? 'Item' : 'File'}</th>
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
                      return (
                        <Fragment key={row.id}>
                          <tr
                            className={`qf-data-row${isOpen ? ' is-open' : ''}`}
                            onClick={() => setExpandedId(isOpen ? null : row.id)}
                          >
                            <td>
                              {isSimple ? (
                                <div className="cell-primary-stack">
                                  <span className="cell-strong">{row.simpleLabel}</span>
                                  <span className="cell-sub mono">{row.file}</span>
                                </div>
                              ) : (
                                <span className="cell-strong mono">{row.file}</span>
                              )}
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
                                {row.statusOverride ?? statusLabel(row.tone, isSimple)}
                              </span>
                            </td>
                            <td className="col-chevron">
                              <button
                                type="button"
                                className="row-chevron-btn"
                                aria-expanded={isOpen}
                                aria-label={`${isOpen ? 'Collapse' : 'Expand'} finding details for ${row.file}`}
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
                                  <p style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>{row.message}</p>
                                  {row.snippet && (
                                    <pre className="code-snippet-box mono">{row.snippet}</pre>
                                  )}
                                  {row.remediation && (
                                    <DiffBlock item={row.remediation} domain={audit.targetLabel} />
                                  )}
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
            )}
          </section>

          <section
            className="qf-compat-card no-print"
            aria-label="Local auto-fix and CI baseline gate"
          >
            <div className="qf-compat-head">
              <div>
                <h2
                  className="qf-compat-title"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}
                >
                  <Wrench size={15} strokeWidth={1.8} />
                  <span>
                    {isSimple
                      ? 'Auto-fix safely & prevent regressions in CI'
                      : 'Dependency-aware auto-fix & offline CI baseline gate'}
                  </span>
                </h2>
                <p className="qf-compat-sub">
                  {isSimple
                    ? 'Runs locally in your repo and CI with zero uploads. Checks Dockerfiles before patching so configs never fail startup.'
                    : 'Zero-Trust offline workflow: cross-checks Dockerfile OpenSSL 3.5+ / OpenSSH 9.9+ dependencies before patching, and blocks ONLY new quantum regressions in PRs.'}
                </p>
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                <button
                  type="button"
                  className="qf-pill-btn sm"
                  onClick={() =>
                    downloadJson('.quantafeed-baseline.json', createRepoBaseline(audit))
                  }
                >
                  <Download size={12} strokeWidth={1.9} />
                  <span>Download .quantafeed-baseline.json</span>
                </button>
                <button
                  type="button"
                  className="qf-pill-btn sm"
                  onClick={() => setShowCiWorkflow((v) => !v)}
                >
                  <GitBranch size={12} strokeWidth={1.9} />
                  <span>{showCiWorkflow ? 'Hide GitHub Action' : 'View GitHub Action YAML'}</span>
                </button>
              </div>
            </div>

            <div className="bridge-grid" style={{ marginTop: 12 }}>
              <div className="bridge-card">
                <div className="bridge-step-num">1 · DRY-RUN AUTO-PATCH</div>
                <div className="bridge-card-title">Preview safe diffs locally</div>
                <p className="bridge-card-desc">
                  Holds back ML-KEM curve edits automatically if a Dockerfile pins OpenSSL &lt; 3.5.
                  Pass <span className="mono">--apply</span> to write safe fixes.
                </p>
                <div className="repro-bar" style={{ padding: '7px 10px' }}>
                  <code className="repro-cmd" style={{ fontSize: 11.5 }}>
                    npx quantafeed-pqc-scan fix
                  </code>
                  <CopyButton text="npx quantafeed-pqc-scan fix" label="Copy" className="btn btn-xs" />
                </div>
              </div>

              <div className="bridge-card">
                <div className="bridge-step-num">2 · LOCK CURRENT BASELINE</div>
                <div className="bridge-card-title">Accept existing debt once</div>
                <p className="bridge-card-desc">
                  Fingerprints existing findings independent of line numbers so normal edits never
                  trigger noisy CI failures.
                </p>
                <div className="repro-bar" style={{ padding: '7px 10px' }}>
                  <code className="repro-cmd" style={{ fontSize: 11.5 }}>
                    npx quantafeed-pqc-scan scan . --save-baseline .quantafeed-baseline.json
                  </code>
                  <CopyButton
                    text="npx quantafeed-pqc-scan scan . --save-baseline .quantafeed-baseline.json"
                    label="Copy"
                    className="btn btn-xs"
                  />
                </div>
              </div>

              <div className="bridge-card">
                <div className="bridge-step-num">3 · OFFLINE GITHUB ACTION</div>
                <div className="bridge-card-title">Fail PRs only on new weak crypto</div>
                <p className="bridge-card-desc">
                  Generates <span className="mono">.github/workflows/quantafeed-pqc.yml</span> with
                  PR summary + CycloneDX 1.6 CBOM artifact.
                </p>
                <div className="repro-bar" style={{ padding: '7px 10px' }}>
                  <code className="repro-cmd" style={{ fontSize: 11.5 }}>
                    npx quantafeed-pqc-scan init-ci -o .github/workflows/quantafeed-pqc.yml
                  </code>
                  <CopyButton
                    text="npx quantafeed-pqc-scan init-ci -o .github/workflows/quantafeed-pqc.yml"
                    label="Copy"
                    className="btn btn-xs"
                  />
                </div>
              </div>
            </div>

            {showCiWorkflow && (
              <div style={{ marginTop: 12 }}>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    marginBottom: 6,
                    gap: 8,
                  }}
                >
                  <span className="mono" style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>
                    .github/workflows/quantafeed-pqc.yml
                  </span>
                  <CopyButton
                    text={workflowYaml}
                    label="Copy workflow YAML"
                    copiedLabel="Copied YAML"
                    className="qf-pill-btn sm"
                  />
                </div>
                <pre
                  className="code-snippet-box mono"
                  style={{ maxHeight: 280, overflow: 'auto', fontSize: 11.5 }}
                >
                  {workflowYaml}
                </pre>
              </div>
            )}
          </section>
        </>
      )}

      {/* Dashed Scan-Your-Own-Laptop Banner (matches Code & keys.png) */}
      <div className="laptop-cta-card no-print">
        <div>
          <div className="laptop-cta-title">Scan your own laptop</div>
          <p className="laptop-cta-sub">Runs locally. Keys never leave your machine.</p>
        </div>
        <div className="laptop-cta-right">
          <code className="laptop-cmd-box mono">{localCmd}</code>
          <button type="button" className="qf-pill-btn" onClick={() => void handleCopyLocal()}>
            {cliCopied ? <Check size={12} strokeWidth={2} /> : null}
            <span>{cliCopied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>

      {/* 3-Way Attach Bridge (visible when no audit yet, or toggled open) */}
      {showBridge && (
        <div className="bridge-grid no-print">
          <div className="bridge-card">
            <div className="bridge-step-num">OPTION A · 100% IN-BROWSER</div>
            <div className="bridge-card-title">Drop quantafeed-report.json</div>
            <p className="bridge-card-desc">
              Run <span className="mono">npx quantafeed-pqc-scan</span> offline, then drop the JSON
              file anywhere in this window. Zero bytes uploaded.
            </p>
            <div
              className="dropzone-box"
              role="button"
              tabIndex={0}
              onClick={onTriggerFileImport}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') onTriggerFileImport();
              }}
            >
              <Upload size={17} strokeWidth={1.7} style={{ color: 'var(--brand-coral)', marginBottom: 4 }} />
              <div style={{ fontSize: 12.5, fontWeight: 500 }}>Click to import JSON</div>
              <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                quantafeed-report.json
              </div>
            </div>
          </div>

          <div className="bridge-card">
            <div className="bridge-step-num">OPTION B · LIVE EPHEMERAL SYNC</div>
            <div className="bridge-card-title">Stream from terminal</div>
            <p className="bridge-card-desc">
              Push metadata-only findings into this open tab. Private keys are never read or sent.
            </p>
            <div className="repro-bar" style={{ padding: '7px 10px' }}>
              <code className="repro-cmd" style={{ fontSize: 11.5 }}>
                {syncCommand}
              </code>
              <CopyButton text={syncCommand} label="Copy" className="btn btn-xs" />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <div className="sync-status-line">
                {syncState === 'listening' && <span className="spinner" />}
                {syncState === 'received' && <span className="sync-dot" />}
                <span>
                  {syncState === 'listening'
                    ? `Listening on ${syncCode}`
                    : syncState === 'received'
                      ? 'Synced from CLI'
                      : 'CLI sync ready'}
                </span>
              </div>
              <button
                type="button"
                className="btn btn-xs btn-ghost"
                onClick={() => setSyncCode(generateSyncCode())}
                title="Generate new session code"
              >
                <RefreshCw size={11} strokeWidth={1.6} />
              </button>
            </div>
          </div>

          <div className="bridge-card">
            <div className="bridge-step-num">OPTION C · PUBLIC GITHUB REPO</div>
            <div className="bridge-card-title">Scan a public repository</div>
            <p className="bridge-card-desc">
              Check Nginx, Caddy, Terraform, WireGuard, JWTs, and crypto configs from a public repo.
            </p>
            <form onSubmit={handleRepoSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <input
                type="text"
                className="text-input mono"
                value={repoInput}
                onChange={(e) => setRepoInput(e.target.value)}
                placeholder="owner/repo"
                aria-label="Public GitHub repository"
              />
              <button
                type="submit"
                className="qf-btn-white"
                disabled={repoLoading || !repoInput.trim()}
              >
                <FolderGit2 size={13} strokeWidth={1.7} />
                <span>{repoLoading ? 'Scanning…' : 'Scan & attach repo'}</span>
              </button>
            </form>
            {repoError && <div style={{ fontSize: 12, color: 'var(--status-exposed-fg)' }}>{repoError}</div>}
          </div>
        </div>
      )}
    </div>
  );
}
