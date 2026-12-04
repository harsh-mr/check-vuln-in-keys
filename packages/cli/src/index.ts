#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import {
  generateCbom,
  getDemoReport,
  normalizeDomainInput,
  probeSshHost,
  scanGithubUserKeys,
  scanLocalAndRepo,
  scanPublicGithubRepo,
  streamDomainScan,
  type ExposureReport,
  type LocalAndRepoAudit,
  type PqcVerdict,
} from '@quantafeed/core';
import { formatVerdict, sanitizeTerminalOutput, setColorEnabled, style } from './ansi.js';
import { parseCliArgs, renderHelpText } from './args.js';
import {
  buildLocalCbom,
  CLI_VERSION,
  formatStreamProgressLine,
  formatSyncPrivacyManifest,
  renderDomainReport,
  renderGithubUserKeys,
  renderLocalAudit,
  renderPrivacyBanner,
  renderSshProbe,
  verdictBreachesThreshold,
} from './formatters.js';
import { startLocalUiServer } from './local-ui-server.js';

export { CLI_VERSION } from './formatters.js';
export { parseCliArgs, renderHelpText } from './args.js';
export { startLocalUiServer } from './local-ui-server.js';

const SYNC_CODE_REGEX = /^[A-Z0-9-]{4,12}$/;

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  confirm?: (prompt: string) => Promise<boolean>;
  fetchImpl?: typeof fetch;
}

const defaultIo: CliIo = {
  stdout: (text) => process.stdout.write(`${sanitizeTerminalOutput(text)}\n`),
  stderr: (text) => process.stderr.write(`${sanitizeTerminalOutput(text)}\n`),
};

function getErrorMessage(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err.length > 0) return err;
  return 'Unexpected error';
}

function writeOutFile(filePath: string, data: unknown): string {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
  return resolved;
}

async function promptConfirm(promptText: string, io: CliIo): Promise<boolean> {
  if (io.confirm) {
    return io.confirm(promptText);
  }
  if (!process.stdin.isTTY) {
    return false;
  }
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stderr,
  });
  try {
    const answer = await rl.question(promptText);
    const normalized = answer.trim().toLowerCase();
    return normalized === 'y' || normalized === 'yes';
  } finally {
    rl.close();
  }
}

async function pushSyncAudit(
  audit: LocalAndRepoAudit,
  rawCode: string,
  serverUrl: string,
  autoYes: boolean,
  isCi: boolean,
  io: CliIo,
): Promise<boolean> {
  const code = rawCode.trim().toUpperCase();
  if (!SYNC_CODE_REGEX.test(code)) {
    io.stderr(
      style.boldRed(
        `Error: Invalid sync code '${rawCode}'. Expected 4-12 uppercase alphanumeric characters or hyphens.`,
      ),
    );
    return false;
  }

  const manifest = formatSyncPrivacyManifest(audit, code, serverUrl);

  if (manifest.containsPrivateKeyMaterial) {
    io.stderr(manifest.fullPrompt.split('\n').slice(0, -1).join('\n'));
    io.stderr(
      style.boldRed(
        'Sync aborted: the audit payload contains private key material. Nothing was uploaded.',
      ),
    );
    return false;
  }

  let confirmed = false;
  if (autoYes) {
    io.stderr(`${manifest.fullPrompt}y (auto-confirmed via --yes)`);
    confirmed = true;
  } else if (isCi || (!io.confirm && !process.stdin.isTTY)) {
    io.stderr(`${manifest.fullPrompt}N`);
    io.stderr(
      style.yellow(
        'Sync aborted: interactive confirmation required (pass --yes for non-interactive sync).',
      ),
    );
    return false;
  } else {
    confirmed = await promptConfirm(manifest.fullPrompt, io);
    if (!confirmed) {
      io.stderr(style.dim('Sync cancelled. Zero bytes were uploaded.'));
      return false;
    }
  }

  const fetchFn = io.fetchImpl ?? globalThis.fetch;
  const endpoint = `${serverUrl.replace(/\/+$/, '')}/api/sync/${encodeURIComponent(code)}`;

  try {
    const response = await fetchFn(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(audit),
    });

    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const errBody = (await response.json()) as { error?: string };
        if (errBody?.error) detail = errBody.error;
      } catch {
        // ignore JSON parse failure
      }
      io.stderr(style.boldRed(`Sync upload failed: ${detail}`));
      return false;
    }

    io.stderr(
      style.boldGreen(`✓ Synced local audit to session ${code} (${endpoint})`),
    );
    return true;
  } catch (err) {
    io.stderr(style.boldRed(`Sync upload failed: ${getErrorMessage(err)}`));
    return false;
  }
}

function classifyGithubTarget(raw: string): { kind: 'user' | 'repo'; value: string } {
  const trimmed = raw.trim();
  if (trimmed.startsWith('@')) {
    return { kind: 'user', value: trimmed.slice(1) };
  }
  const stripped = trimmed
    .replace(/^https?:\/\/(www\.)?github\.com\//i, '')
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '');

  const parts = stripped.split('/').filter(Boolean);
  if (parts.length >= 2) {
    return { kind: 'repo', value: `${parts[0]}/${parts[1]}` };
  }
  return { kind: 'user', value: parts[0] ?? trimmed };
}

/** Exit code returned when a CI gate is set but the scan could not reach a verdict. */
export const EXIT_INCONCLUSIVE = 3;

function computeExitCode(
  verdict: PqcVerdict,
  failOn: 'exposed' | 'interim' | undefined,
  /**
   * True for live network probes (domain, ssh) where INCONCLUSIVE means "could not be
   * measured". Local/repo audits report INCONCLUSIVE when nothing was found, which is fine.
   */
  failOnInconclusive: boolean,
  io: CliIo,
): number {
  if (!failOn) return 0;
  if (verdict === 'INCONCLUSIVE' && failOnInconclusive) {
    // Fail closed: a timeout, DNS failure or middlebox drop must not pass a CI gate.
    io.stderr(
      style.boldYellow(
        `CI gate: verdict is INCONCLUSIVE (nothing could be verified). Exiting ${EXIT_INCONCLUSIVE}; pass --allow-inconclusive to ignore.`,
      ),
    );
    return EXIT_INCONCLUSIVE;
  }
  return verdictBreachesThreshold(verdict, failOn) ? 2 : 0;
}

export async function runCli(argv: string[], io: CliIo = defaultIo): Promise<number> {
  const parsed = parseCliArgs(argv);

  if (parsed.noColor || (process.env.NO_COLOR !== undefined && process.env.NO_COLOR !== '')) {
    setColorEnabled(false);
  } else if (parsed.json || parsed.cbom) {
    setColorEnabled(false);
  }

  if (parsed.command === 'version') {
    io.stdout(`quantafeed v${CLI_VERSION}`);
    return 0;
  }

  if (parsed.command === 'help') {
    io.stdout(renderHelpText(CLI_VERSION));
    return 0;
  }

  if (parsed.errors.length > 0) {
    for (const err of parsed.errors) {
      io.stderr(style.boldRed(`Error: ${err}`));
    }
    io.stderr(style.dim('Run `quantafeed --help` for usage.'));
    return 1;
  }

  const machineOutput = parsed.json || parsed.cbom;

  // -------------------------------------------------------------------------
  // Command: `quantafeed domain <domain>`
  // -------------------------------------------------------------------------
  if (parsed.command === 'domain') {
    const rawDomain = parsed.target ?? (parsed.demo ? 'acme.example' : '');
    if (!rawDomain) {
      io.stderr(style.boldRed('Error: Missing domain. Usage: quantafeed domain <domain>'));
      return 1;
    }

    let domain = rawDomain;
    if (!parsed.demo) {
      try {
        domain = normalizeDomainInput(rawDomain);
      } catch (err) {
        io.stderr(style.boldRed(`Error: ${getErrorMessage(err)}`));
        return 1;
      }
    }

    if (!machineOutput) {
      io.stderr(style.bold(`Scanning ${domain}${parsed.demo ? ' (offline demo)' : ''}…`));
    }

    let finalReport: ExposureReport | null = null;
    try {
      for await (const event of streamDomainScan(domain, {
        demo: parsed.demo,
        maxSubdomains: parsed.maxSubdomains,
      })) {
        if (event.type === 'complete') {
          finalReport = event.report;
        } else if (event.type === 'error') {
          throw new Error(event.message);
        } else if (!machineOutput && !parsed.ci) {
          switch (event.type) {
            case 'started':
              io.stderr(formatStreamProgressLine('START', `Target ${event.domain}`));
              break;
            case 'telemetry':
              io.stderr(formatStreamProgressLine('TRACE', event.message));
              break;
            case 'apex':
              io.stderr(
                formatStreamProgressLine(
                  'APEX',
                  `${event.data.host} → ${formatVerdict(event.data.verdict)} (${event.data.wire?.negotiatedGroup?.name ?? event.data.errorCode ?? 'probed'})`,
                ),
              );
              break;
            case 'email_dns':
              io.stderr(
                formatStreamProgressLine(
                  'EMAIL/DNS',
                  `${formatVerdict(event.data.verdict)} · ${event.data.summary}`,
                ),
              );
              break;
            case 'subdomain':
              io.stderr(
                formatStreamProgressLine(
                  'SUBDOMAIN',
                  `${event.data.host} → ${formatVerdict(event.data.verdict)} (${event.data.wire?.negotiatedGroup?.name ?? event.data.errorCode ?? 'probed'})`,
                ),
              );
              break;
            case 'saas_vendor':
              io.stderr(
                formatStreamProgressLine(
                  'VENDOR',
                  `${event.data.name} (${event.data.operationalHost}) → ${formatVerdict(event.data.verdict)}`,
                ),
              );
              break;
            case 'identity':
              io.stderr(
                formatStreamProgressLine(
                  'LOGIN',
                  event.data.providers.length > 0
                    ? `${formatVerdict(event.data.verdict)} · ${event.data.summary}`
                    : event.data.summary,
                ),
              );
              break;
          }
        }
      }
    } catch (err) {
      io.stderr(style.boldRed(`Domain scan failed: ${getErrorMessage(err)}`));
      return 1;
    }

    if (!finalReport) {
      io.stderr(style.boldRed('Domain scan ended without producing a final report.'));
      return 1;
    }

    const payload = parsed.cbom ? generateCbom(finalReport) : finalReport;

    if (parsed.out) {
      const written = writeOutFile(parsed.out, payload);
      io.stderr(style.dim(`Wrote ${parsed.cbom ? 'CycloneDX 1.6 CBOM' : 'JSON report'} to ${written}`));
    }

    if (machineOutput) {
      io.stdout(JSON.stringify(payload, null, 2));
    } else {
      io.stdout('');
      io.stdout(renderDomainReport(finalReport));
    }

    if (finalReport.partial) {
      io.stderr(
        style.boldYellow(
          'Warning: scan hit its time budget before every probe finished — this report is partial.',
        ),
      );
    }

    return computeExitCode(
      finalReport.overallVerdict,
      parsed.failOn,
      !parsed.allowInconclusive,
      io,
    );
  }

  // -------------------------------------------------------------------------
  // Command: `quantafeed ssh <host> [--port 22]`
  // -------------------------------------------------------------------------
  if (parsed.command === 'ssh') {
    if (!parsed.target) {
      io.stderr(style.boldRed('Error: Missing host. Usage: quantafeed ssh <host> [--port 22]'));
      return 1;
    }

    const sshPort = parsed.port ?? 22;
    try {
      const result = await probeSshHost(parsed.target, sshPort);
      if (parsed.out) {
        const written = writeOutFile(parsed.out, result);
        io.stderr(style.dim(`Wrote SSH probe JSON to ${written}`));
      }
      if (machineOutput) {
        io.stdout(JSON.stringify(result, null, 2));
      } else {
        io.stdout(renderSshProbe(result));
      }
      return computeExitCode(result.verdict, parsed.failOn, !parsed.allowInconclusive, io);
    } catch (err) {
      io.stderr(style.boldRed(`SSH probe failed: ${getErrorMessage(err)}`));
      return 1;
    }
  }

  // -------------------------------------------------------------------------
  // Command: `quantafeed github <@user | owner/repo>`
  // -------------------------------------------------------------------------
  if (parsed.command === 'github') {
    if (!parsed.target) {
      io.stderr(
        style.boldRed('Error: Missing target. Usage: quantafeed github <@user | owner/repo>'),
      );
      return 1;
    }

    const ghTarget = classifyGithubTarget(parsed.target);

    if (ghTarget.kind === 'user') {
      try {
        const result = await scanGithubUserKeys(ghTarget.value);
        if (parsed.out) {
          const written = writeOutFile(parsed.out, result);
          io.stderr(style.dim(`Wrote GitHub user keys audit to ${written}`));
        }
        if (machineOutput) {
          io.stdout(JSON.stringify(result, null, 2));
        } else {
          io.stdout(renderGithubUserKeys(result));
        }
        return computeExitCode(result.verdict, parsed.failOn, false, io);
      } catch (err) {
        io.stderr(style.boldRed(`GitHub user audit failed: ${getErrorMessage(err)}`));
        return 1;
      }
    }

    // Public GitHub repo tarball scan
    try {
      const audit = await scanPublicGithubRepo(ghTarget.value);
      const payload = parsed.cbom ? buildLocalCbom(audit) : audit;

      if (parsed.out) {
        const written = writeOutFile(parsed.out, payload);
        io.stderr(
          style.dim(`Wrote ${parsed.cbom ? 'CycloneDX 1.6 CBOM' : 'repo audit JSON'} to ${written}`),
        );
      }

      if (parsed.sync) {
        await pushSyncAudit(audit, parsed.sync, parsed.server, parsed.yes, parsed.ci, io);
      }

      if (machineOutput) {
        io.stdout(JSON.stringify(payload, null, 2));
      } else {
        io.stdout(renderLocalAudit(audit, false));
      }
      return computeExitCode(audit.verdict, parsed.failOn, false, io);
    } catch (err) {
      io.stderr(style.boldRed(`GitHub repo audit failed: ${getErrorMessage(err)}`));
      return 1;
    }
  }

  // -------------------------------------------------------------------------
  // Default Command: `quantafeed [scan] [path]` (Local Machine + Repo Offline Audit)
  // -------------------------------------------------------------------------
  let audit: LocalAndRepoAudit;
  if (parsed.demo) {
    const demoReport = getDemoReport('acme');
    if (demoReport.localAudit) {
      audit = demoReport.localAudit;
    } else {
      audit = {
        scannedAt: demoReport.scannedAt,
        targetLabel: 'acme.example (offline demo)',
        source: 'cli_local',
        privacyGuarantee:
          'Offline demo fixture · Zero telemetry · Private keys are NEVER read',
        tools: [],
        sshKeys: [],
        codeFindings: [],
        filesScanned: 0,
        verdict: demoReport.overallVerdict,
      };
    }
  } else {
    const targetDir = parsed.target ? path.resolve(parsed.target) : process.cwd();
    try {
      audit = await scanLocalAndRepo(targetDir, {
        skipTools: parsed.skipTools,
        skipSsh: parsed.skipSsh,
        skipRepo: parsed.skipRepo,
      });
    } catch (err) {
      io.stderr(style.boldRed(`Local scan failed: ${getErrorMessage(err)}`));
      return 1;
    }
  }

  // Optional `--ui [--port 3001]` local Web UI mode
  if (parsed.ui) {
    const uiPort = parsed.port ?? 3001;
    if (!machineOutput) {
      io.stdout(renderPrivacyBanner());
    }
    const started = await startLocalUiServer({
      port: uiPort,
      host: '127.0.0.1',
      localPreload: audit,
    });
    io.stdout(
      `Local Web UI ready at http://127.0.0.1:${started.port} (pre-loaded with local machine + repo findings)`,
    );
    io.stdout(style.dim('Press Ctrl+C to stop.'));

    await new Promise<void>((resolve) => {
      const stop = () => {
        void started.close().finally(() => resolve());
      };
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });

    return 0;
  }

  // Optional `--sync <code>` ephemeral bridge upload (with mandatory Privacy Manifest)
  if (parsed.sync) {
    const ok = await pushSyncAudit(
      audit,
      parsed.sync,
      parsed.server,
      parsed.yes,
      parsed.ci,
      io,
    );
    if (!ok) {
      return 1;
    }
  }

  const payload = parsed.cbom
    ? parsed.demo
      ? generateCbom(getDemoReport('acme'))
      : buildLocalCbom(audit)
    : audit;

  if (parsed.out) {
    const written = writeOutFile(parsed.out, payload);
    io.stderr(
      style.dim(`Wrote ${parsed.cbom ? 'CycloneDX 1.6 CBOM' : 'JSON report'} to ${written}`),
    );
  }

  if (machineOutput) {
    io.stdout(JSON.stringify(payload, null, 2));
  } else {
    io.stdout(renderLocalAudit(audit, true));
  }

  return computeExitCode(audit.verdict, parsed.failOn, false, io);
}

function isDirectEntrypoint(): boolean {
  const arg1 = process.argv[1];
  if (!arg1) return false;
  try {
    const selfPath = fileURLToPath(import.meta.url);
    return (
      path.resolve(arg1) === path.resolve(selfPath) ||
      fs.realpathSync(arg1) === fs.realpathSync(selfPath) ||
      path.basename(arg1) === 'quantafeed'
    );
  } catch {
    return false;
  }
}

if (isDirectEntrypoint()) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(`Fatal error: ${getErrorMessage(err)}\n`);
      process.exitCode = 1;
    });
}
