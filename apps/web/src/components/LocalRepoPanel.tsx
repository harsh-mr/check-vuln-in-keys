import { useEffect, useState, type FormEvent } from 'react';
import {
  FileCode2,
  FolderGit2,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Upload,
  Wrench,
} from 'lucide-react';
import type { LocalAndRepoAudit } from '@quantafeed/core/browser';
import {
  fetchGithubRepoAudit,
  generateSyncCode,
  subscribeSyncStream,
} from '../lib/api';
import { DiffBlock } from './DiffBlock';
import { ClockBadge, CopyButton, VerdictBadge } from './VerdictBadge';

interface LocalRepoPanelProps {
  audit: LocalAndRepoAudit | null;
  onAttachAudit: (audit: LocalAndRepoAudit) => void;
  onTriggerFileImport: () => void;
  standalone?: boolean;
}

export function LocalRepoPanel({
  audit,
  onAttachAudit,
  onTriggerFileImport,
  standalone = false,
}: LocalRepoPanelProps) {
  const [syncCode, setSyncCode] = useState<string>(() => generateSyncCode());
  const [syncState, setSyncState] = useState<'listening' | 'received' | 'offline'>('listening');
  const [repoInput, setRepoInput] = useState('');
  const [repoLoading, setRepoLoading] = useState(false);
  const [repoError, setRepoError] = useState<string | null>(null);
  const [showBridge, setShowBridge] = useState(!audit);

  useEffect(() => {
    if (audit) {
      setShowBridge(false);
    }
  }, [audit]);

  // Listen to live ephemeral CLI sync stream whenever bridge is open
  useEffect(() => {
    if (!showBridge) return;
    setSyncState('listening');
    const unsubscribe = subscribeSyncStream(
      syncCode,
      (incoming) => {
        setSyncState('received');
        onAttachAudit(incoming);
      },
      () => {
        setSyncState('offline');
      },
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Seamless 3-Way Bridge (visible when no audit yet, or toggled to replace/attach another) */}
      {showBridge && (
        <div className="bridge-grid no-print">
          {/* Way A: Drag & Drop JSON (100% browser local) */}
          <div className="bridge-card">
            <div className="bridge-step-num">OPTION A · 100% IN-BROWSER</div>
            <div className="bridge-card-title">Drop quantafeed-report.json</div>
            <p className="bridge-card-desc">
              Run <span className="mono">npx quantafeed-pqc-scan</span> offline, then drop the JSON file
              anywhere in this window. Merged locally in your browser — zero bytes uploaded.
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
              <Upload size={18} strokeWidth={1.6} style={{ color: 'var(--accent)', marginBottom: 4 }} />
              <div style={{ fontSize: 12.5, fontWeight: 500 }}>Click to import JSON</div>
              <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                quantafeed-report.json
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
              <code className="mono" style={{ fontSize: 11, color: 'var(--ink-secondary)' }}>
                npx quantafeed-pqc-scan --json --out quantafeed-report.json
              </code>
              <CopyButton
                text="npx quantafeed-pqc-scan --json --out quantafeed-report.json"
                label="Copy"
                className="btn btn-xs"
              />
            </div>
          </div>

          {/* Way B: Live Ephemeral CLI Sync */}
          <div className="bridge-card">
            <div className="bridge-step-num">OPTION B · LIVE EPHEMERAL SYNC</div>
            <div className="bridge-card-title">Stream from Terminal via SSE</div>
            <p className="bridge-card-desc">
              Push metadata-only findings directly into this open tab. CLI displays a Pre-Upload
              Privacy Manifest before sending; 30-min memory TTL, zero disk persistence.
            </p>
            <div className="repro-bar" style={{ padding: '7px 10px' }}>
              <code className="repro-cmd" style={{ fontSize: 12 }}>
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
                    ? `Listening on session ${syncCode}`
                    : syncState === 'received'
                      ? 'Synced from CLI'
                      : 'Start local API for live sync'}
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

          {/* Way C: Public GitHub Repo Attach */}
          <div className="bridge-card">
            <div className="bridge-step-num">OPTION C · ZERO-INSTALL REPO SCAN</div>
            <div className="bridge-card-title">Attach Public GitHub Repo</div>
            <p className="bridge-card-desc">
              Audit Nginx, Caddy, Terraform, Kubernetes, WireGuard, JWTs, Dockerfiles, and crypto
              dependencies directly from a public repository tarball.
            </p>
            <form onSubmit={handleRepoSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <input
                type="text"
                className="text-input mono"
                value={repoInput}
                onChange={(e) => setRepoInput(e.target.value)}
                placeholder="owner/repo or github.com/owner/repo"
                aria-label="Public GitHub repository"
              />
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={repoLoading || !repoInput.trim()}
              >
                <FolderGit2 size={14} strokeWidth={1.6} />
                <span>{repoLoading ? 'Scanning Tarball…' : 'Scan & Attach Repo'}</span>
              </button>
            </form>
            {repoError && (
              <div style={{ fontSize: 12, color: 'var(--status-exposed-fg)' }}>{repoError}</div>
            )}
          </div>
        </div>
      )}

      {/* Loaded Layer 2 Audit Results */}
      {audit && (
        <>
          <div className="privacy-bar">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <ShieldCheck size={15} strokeWidth={1.8} />
              <span>{audit.privacyGuarantee}</span>
              <span className="meta-pill">SOURCE: {audit.source.toUpperCase()}</span>
              <span className="meta-pill">TARGET: {audit.targetLabel}</span>
              <span className="meta-pill">{audit.filesScanned} FILES SCANNED</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <VerdictBadge verdict={audit.verdict} />
              {!standalone && (
                <button
                  type="button"
                  className="btn btn-xs no-print"
                  onClick={() => setShowBridge((v) => !v)}
                >
                  {showBridge ? 'Hide Bridge' : 'Replace / Attach Another'}
                </button>
              )}
            </div>
          </div>

          {audit.partial && (
            <div className="port25-notice" role="status">
              <strong>Partial Repository Scan:</strong>{' '}
              <span>
                {audit.truncatedReason ??
                  `Stopped after ${audit.filesScanned} files due to scan limits; run \`npx quantafeed-pqc-scan\` locally for full coverage.`}
              </span>
            </div>
          )}

          {/* 1. Local Toolchain PQC Support Matrix */}
          {audit.tools.length > 0 && (
            <section className="panel">
              <div className="panel-header">
                <div className="panel-title">
                  <Wrench size={14} strokeWidth={1.6} />
                  <span>Local Toolchain PQC Support Matrix</span>
                  <span className="meta-pill">{audit.tools.length} tools</span>
                </div>
              </div>
              <div className="table-scroll">
                <table className="metro-table">
                  <thead>
                    <tr>
                      <th>Tool</th>
                      <th>Installed</th>
                      <th>Min PQC Version</th>
                      <th>Verdict</th>
                      <th>Notes / Upgrade</th>
                    </tr>
                  </thead>
                  <tbody>
                    {audit.tools.map((t) => (
                      <tr key={t.tool}>
                        <td className="mono" style={{ fontWeight: 600 }}>
                          {t.tool}
                        </td>
                        <td className="mono">
                          {t.installed ? t.version ?? 'installed' : 'not installed'}
                          {t.tlsBackend && (
                            <div style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                              {t.tlsBackend}
                            </div>
                          )}
                        </td>
                        <td className="mono" style={{ color: 'var(--ink-secondary)' }}>
                          {t.minPqcVersion}
                        </td>
                        <td>
                          <VerdictBadge verdict={t.verdict} />
                        </td>
                        <td>
                          <div style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                            {t.note}
                          </div>
                          {t.upgradeCommand && (
                            <div
                              style={{
                                marginTop: 6,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: 6,
                                padding: '2px 7px',
                                background: 'var(--bg-code)',
                                border: '1px solid var(--border-hairline)',
                                borderRadius: 3,
                              }}
                            >
                              <Terminal size={11} style={{ color: 'var(--ink-muted)' }} />
                              <code className="mono" style={{ fontSize: 11.5 }}>
                                {t.upgradeCommand}
                              </code>
                              <CopyButton
                                text={t.upgradeCommand}
                                label="Copy"
                                className="btn btn-xs btn-ghost"
                              />
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* 2. ~/.ssh Public Key & Config Audit */}
          {audit.sshKeys.length > 0 && (
            <section className="panel">
              <div className="panel-header">
                <div className="panel-title">
                  <KeyRound size={14} strokeWidth={1.6} />
                  <span>SSH Public Key &amp; Config Inventory</span>
                  <span className="meta-pill">{audit.sshKeys.length} entries</span>
                </div>
                <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                  Private key files are never opened or read
                </span>
              </div>
              <div className="table-scroll">
                <table className="metro-table">
                  <thead>
                    <tr>
                      <th>File / Entry</th>
                      <th>Source</th>
                      <th>Key Type</th>
                      <th>Verdict</th>
                      <th>Guidance</th>
                    </tr>
                  </thead>
                  <tbody>
                    {audit.sshKeys.map((k, idx) => (
                      <tr key={`${k.file}-${idx}`}>
                        <td>
                          <div className="mono" style={{ fontWeight: 500 }}>
                            {k.file}
                          </div>
                          {k.comment && (
                            <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                              {k.comment}
                            </div>
                          )}
                        </td>
                        <td>
                          <span className="meta-pill">
                            {k.source === 'private_unread' && (
                              <Lock size={10} strokeWidth={1.8} />
                            )}
                            <span>{k.source}</span>
                          </span>
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {k.keyType}
                          {k.bits ? ` (${k.bits}-bit)` : ''}
                        </td>
                        <td>
                          <VerdictBadge verdict={k.verdict} />
                        </td>
                        <td style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                          {k.note}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* 3. Code & Infrastructure Findings */}
          <section className="panel">
            <div className="panel-header">
              <div className="panel-title">
                <FileCode2 size={14} strokeWidth={1.6} />
                <span>Codebase &amp; Infrastructure Findings</span>
                <span className="meta-pill">{audit.codeFindings.length} findings</span>
              </div>
            </div>
            {audit.codeFindings.length === 0 ? (
              <div className="empty-state">
                No classical 256-bit ECC, legacy TLS, WireGuard PSK, or weak crypto configs detected
                across {audit.filesScanned} scanned files.
              </div>
            ) : (
              <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                {audit.codeFindings.map((cf) => (
                  <div
                    key={cf.id}
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 8,
                      paddingBottom: 14,
                      borderBottom: '1px solid var(--border-hairline)',
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        flexWrap: 'wrap',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                      }}
                    >
                      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 7 }}>
                        <VerdictBadge verdict={cf.verdict} />
                        <span className="meta-pill">{cf.category.toUpperCase()}</span>
                        <span className="mono" style={{ fontWeight: 600, fontSize: 13 }}>
                          {cf.file}:{cf.line}
                        </span>
                        <span className="meta-pill">{cf.algorithm}</span>
                      </div>
                      <ClockBadge clock={cf.clock} />
                    </div>
                    <p style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>{cf.message}</p>
                    {cf.snippet && (
                      <pre
                        className="mono"
                        style={{
                          margin: 0,
                          padding: '7px 11px',
                          background: 'var(--bg-code)',
                          border: '1px solid var(--border-hairline)',
                          borderRadius: 4,
                          fontSize: 12,
                          overflowX: 'auto',
                        }}
                      >
                        {cf.snippet}
                      </pre>
                    )}
                    <DiffBlock item={cf.remediation} />
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
