import net from 'node:net';
import {
  buildClientHello,
  GROUP_SECP256R1,
  GROUP_SECP384R1,
  GROUP_X25519,
  GROUP_X25519_MLKEM768,
  parseServerHelloRecord,
} from '@quantafeed/core';
import { renderBoxTable, style } from './ansi.js';

export type CliNettestId = 'pq_only' | 'control' | 'big_chain' | 'h3' | 'big_dns';
export type CliNettestOutcome =
  | 'ok'
  | 'failed_fast'
  | 'timed_out'
  | 'unsupported'
  | 'not_configured';
export type CliNetworkVerdict = 'ready' | 'partly' | 'not_ready' | 'unknown';

export interface CliNettestEndpoints {
  pq_only?: string;
  control?: string;
  big_chain?: string;
  h3?: string;
  big_dns?: string;
}

export interface CliNettestItem {
  id: CliNettestId;
  label: string;
  endpoint: string | null;
  outcome: CliNettestOutcome;
  latencyMs: number | null;
  negotiatedGroup?: string;
  detail: string;
}

export interface CliNetworkReport {
  ranAt: string;
  verdict: CliNetworkVerdict;
  summary: string;
  submitted: boolean;
  submitServer?: string;
  tests: CliNettestItem[];
}

export const DEFAULT_CLI_NETTEST_HOST = 'https://quantafeed.com';

const DEFAULT_TIMEOUT_MS = 6000;
const FAST_FAIL_MS = 300;
const TLS13_SUITES = [0x1302, 0x1301, 0x1303];

export function resolveCliNettestEndpoints(
  flags: CliNettestEndpoints,
  env: NodeJS.ProcessEnv = process.env,
): CliNettestEndpoints {
  const clean = (v: string | undefined): string | undefined => {
    const trimmed = v?.trim();
    return trimmed && trimmed.length > 0 ? trimmed : undefined;
  };
  const resolved: CliNettestEndpoints = {
    pq_only: clean(flags.pq_only ?? env.QUANTAFEED_NETTEST_PQ_ONLY),
    control: clean(flags.control ?? env.QUANTAFEED_NETTEST_CONTROL),
    big_chain: clean(flags.big_chain ?? env.QUANTAFEED_NETTEST_BIG_CHAIN),
    h3: clean(flags.h3 ?? env.QUANTAFEED_NETTEST_H3),
    big_dns: clean(flags.big_dns ?? env.QUANTAFEED_NETTEST_BIG_DNS),
  };

  // Zero-config default: when no flags or QUANTAFEED_NETTEST_* env vars are set,
  // probe quantafeed.com directly with raw PQ-only and classical ClientHellos.
  const anyExplicit = Boolean(
    resolved.pq_only || resolved.control || resolved.big_chain || resolved.h3 || resolved.big_dns,
  );
  if (!anyExplicit) {
    return {
      ...resolved,
      pq_only: DEFAULT_CLI_NETTEST_HOST,
      control: DEFAULT_CLI_NETTEST_HOST,
    };
  }

  return resolved;
}

function parseTargetHostPort(raw: string): { host: string; port: number; url: string } {
  const withProto = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  const u = new URL(withProto);
  const port = u.port ? Number.parseInt(u.port, 10) : u.protocol === 'http:' ? 80 : 443;
  return { host: u.hostname, port, url: withProto.replace(/\/+$/, '') };
}

function buildProbeFetchUrl(raw: string): string {
  const withProto = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  const clean = withProto.replace(/\/+$/, '');
  const hasLeaf =
    /\.json$/i.test(clean) || /\/nettest\/mock\/(?:ok|fail|timeout)$/i.test(clean);
  return hasLeaf ? clean : `${clean}/probe.json`;
}

async function probeRawClientHello(
  rawEndpoint: string,
  mode: 'pq_only' | 'classical',
  timeoutMs = DEFAULT_TIMEOUT_MS,
): Promise<{
  outcome: CliNettestOutcome;
  latencyMs: number;
  negotiatedGroup?: string;
  detail: string;
}> {
  let host: string;
  let port: number;
  try {
    ({ host, port } = parseTargetHostPort(rawEndpoint));
  } catch (err) {
    return {
      outcome: 'failed_fast',
      latencyMs: 0,
      detail: `Invalid endpoint '${rawEndpoint}': ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const hello = buildClientHello({
    host,
    supportedGroups:
      mode === 'pq_only'
        ? [GROUP_X25519_MLKEM768]
        : [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1],
    keyShareGroups: mode === 'pq_only' ? [GROUP_X25519_MLKEM768] : [GROUP_X25519],
    supportedVersions: [0x0304],
    cipherSuites: TLS13_SUITES,
  });

  const startedAt = Date.now();

  return new Promise((resolve) => {
    let settled = false;
    const chunks: Buffer[] = [];
    const finish = (res: {
      outcome: CliNettestOutcome;
      latencyMs: number;
      negotiatedGroup?: string;
      detail: string;
    }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(res);
    };

    const socket = net.connect({ host, port });
    const timer = setTimeout(() => {
      finish({
        outcome: 'timed_out',
        latencyMs: Date.now() - startedAt,
        detail: `TLS ${mode} ClientHello (${hello.length} B) timed out after ${timeoutMs} ms`,
      });
    }, timeoutMs);

    socket.once('connect', () => {
      socket.write(hello);
    });

    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
      const combined = Buffer.concat(chunks);
      if (combined.length < 5) return;
      const recordLen = combined.readUInt16BE(3);
      if (combined.length < 5 + recordLen) return;

      const parsed = parseServerHelloRecord(combined);
      const elapsed = Date.now() - startedAt;
      if (parsed.kind === 'server_hello') {
        const groupName = parsed.selectedGroup?.name;
        if (mode === 'pq_only' && !parsed.selectedGroup?.pqc) {
          finish({
            outcome: 'failed_fast',
            latencyMs: elapsed,
            ...(groupName ? { negotiatedGroup: groupName } : {}),
            detail: `Server did not negotiate ML-KEM (selected ${groupName ?? 'unknown'})`,
          });
          return;
        }
        finish({
          outcome: 'ok',
          latencyMs: elapsed,
          ...(groupName ? { negotiatedGroup: groupName } : {}),
          detail: `Negotiated ${groupName ?? parsed.negotiatedVersion ?? 'TLS 1.3'} (${hello.length} B ClientHello) in ${elapsed} ms`,
        });
        return;
      }

      if (parsed.kind === 'alert') {
        finish({
          outcome: elapsed < FAST_FAIL_MS ? 'failed_fast' : 'timed_out',
          latencyMs: elapsed,
          detail: `TLS alert (${parsed.error ?? parsed.alertDescription ?? 'handshake_failure'}) in ${elapsed} ms`,
        });
        return;
      }

      finish({
        outcome: elapsed < FAST_FAIL_MS ? 'failed_fast' : 'timed_out',
        latencyMs: elapsed,
        detail: `Unexpected TLS record (${parsed.kind}) in ${elapsed} ms`,
      });
    });

    socket.once('error', (err) => {
      const elapsed = Date.now() - startedAt;
      finish({
        outcome: elapsed < FAST_FAIL_MS ? 'failed_fast' : 'timed_out',
        latencyMs: elapsed,
        detail: `${err.message} (${elapsed} ms)`,
      });
    });

    socket.once('close', () => {
      const elapsed = Date.now() - startedAt;
      finish({
        outcome: elapsed < FAST_FAIL_MS ? 'failed_fast' : 'timed_out',
        latencyMs: elapsed,
        detail: `Connection closed before ServerHello (${elapsed} ms)`,
      });
    });
  });
}

async function probeHttpEndpoint(
  rawEndpoint: string,
  fetchImpl: typeof fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
): Promise<{
  outcome: CliNettestOutcome;
  latencyMs: number;
  detail: string;
}> {
  const url = buildProbeFetchUrl(rawEndpoint);
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const startedAt = Date.now();
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      signal: controller.signal,
      headers: { 'Cache-Control': 'no-store' },
    });
    const elapsed = Date.now() - startedAt;
    await res.text().catch(() => {});
    if (res.ok) {
      return {
        outcome: 'ok',
        latencyMs: elapsed,
        detail: `HTTP ${res.status} in ${elapsed} ms`,
      };
    }
    return {
      outcome: elapsed < FAST_FAIL_MS ? 'failed_fast' : 'timed_out',
      latencyMs: elapsed,
      detail: `HTTP ${res.status} in ${elapsed} ms`,
    };
  } catch (err) {
    const elapsed = Date.now() - startedAt;
    const isAbort = timedOut || (err instanceof Error && err.name === 'AbortError');
    return {
      outcome: isAbort ? 'timed_out' : elapsed < FAST_FAIL_MS ? 'failed_fast' : 'timed_out',
      latencyMs: elapsed,
      detail: isAbort
        ? `Timed out after ${elapsed} ms`
        : `${err instanceof Error ? err.message : String(err)} (${elapsed} ms)`,
    };
  } finally {
    clearTimeout(timer);
  }
}

export function deriveCliNetworkVerdict(tests: readonly CliNettestItem[]): {
  verdict: CliNetworkVerdict;
  summary: string;
} {
  const byId = new Map(tests.map((t) => [t.id, t]));
  const pq = byId.get('pq_only');
  const ctrl = byId.get('control');
  const anyConfigured = tests.some((t) => t.outcome !== 'not_configured');

  if (!anyConfigured) {
    return {
      verdict: 'unknown',
      summary:
        'No network test endpoints configured. Pass --pq-only / --control / --big-chain or set QUANTAFEED_NETTEST_* env vars.',
    };
  }
  if (!pq || pq.outcome === 'not_configured') {
    return {
      verdict: 'unknown',
      summary: 'PQ-only endpoint not configured (set --pq-only or QUANTAFEED_NETTEST_PQ_ONLY).',
    };
  }
  if (pq.outcome !== 'ok') {
    if (ctrl?.outcome === 'ok') {
      return {
        verdict: 'not_ready',
        summary: `Classical control succeeded (${ctrl.latencyMs} ms), while PQ-only X25519MLKEM768 ${pq.outcome}.`,
      };
    }
    if (ctrl && ctrl.outcome !== 'not_configured') {
      return {
        verdict: 'unknown',
        summary: 'Both PQ-only and classical control endpoints failed — check network connectivity.',
      };
    }
    return {
      verdict: 'not_ready',
      summary: `PQ-only X25519MLKEM768 ClientHello ${pq.outcome}.`,
    };
  }

  const secondaryFailed = tests.some(
    (t) =>
      t.id !== 'pq_only' &&
      t.id !== 'control' &&
      (t.outcome === 'failed_fast' || t.outcome === 'timed_out'),
  );
  if (secondaryFailed) {
    return {
      verdict: 'partly',
      summary: 'X25519MLKEM768 handshake succeeded, but one or more secondary size/transport checks failed.',
    };
  }

  return {
    verdict: 'ready',
    summary: 'Network path negotiated X25519MLKEM768 cleanly and passed all configured checks.',
  };
}

export interface RunCliNetworkOptions {
  endpoints: CliNettestEndpoints;
  submit: boolean;
  serverUrl: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export async function runCliNetworkTest(
  options: RunCliNetworkOptions,
): Promise<CliNetworkReport> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const ep = options.endpoints;

  const [pqRes, ctrlRes, bigChainRes, h3Res, bigDnsRes] = await Promise.all([
    ep.pq_only
      ? probeRawClientHello(ep.pq_only, 'pq_only', timeoutMs)
      : Promise.resolve(null),
    ep.control
      ? probeRawClientHello(ep.control, 'classical', timeoutMs)
      : Promise.resolve(null),
    ep.big_chain ? probeHttpEndpoint(ep.big_chain, fetchImpl, timeoutMs) : Promise.resolve(null),
    ep.h3 ? probeHttpEndpoint(ep.h3, fetchImpl, timeoutMs) : Promise.resolve(null),
    ep.big_dns ? probeHttpEndpoint(ep.big_dns, fetchImpl, timeoutMs) : Promise.resolve(null),
  ]);

  const tests: CliNettestItem[] = [
    {
      id: 'pq_only',
      label: 'PQ-only TLS (X25519MLKEM768)',
      endpoint: ep.pq_only ?? null,
      outcome: pqRes?.outcome ?? 'not_configured',
      latencyMs: pqRes?.latencyMs ?? null,
      ...(pqRes?.negotiatedGroup ? { negotiatedGroup: pqRes.negotiatedGroup } : {}),
      detail: pqRes?.detail ?? 'Not configured (QUANTAFEED_NETTEST_PQ_ONLY)',
    },
    {
      id: 'control',
      label: 'Classical TLS control',
      endpoint: ep.control ?? null,
      outcome: ctrlRes?.outcome ?? 'not_configured',
      latencyMs: ctrlRes?.latencyMs ?? null,
      ...(ctrlRes?.negotiatedGroup ? { negotiatedGroup: ctrlRes.negotiatedGroup } : {}),
      detail: ctrlRes?.detail ?? 'Not configured (QUANTAFEED_NETTEST_CONTROL)',
    },
    {
      id: 'big_chain',
      label: 'Large cert flight (~16 KB)',
      endpoint: ep.big_chain ?? null,
      outcome: bigChainRes?.outcome ?? 'not_configured',
      latencyMs: bigChainRes?.latencyMs ?? null,
      detail: bigChainRes?.detail ?? 'Not configured (QUANTAFEED_NETTEST_BIG_CHAIN)',
    },
    {
      id: 'h3',
      label: 'HTTP/3 endpoint check',
      endpoint: ep.h3 ?? null,
      outcome: h3Res?.outcome ?? 'not_configured',
      latencyMs: h3Res?.latencyMs ?? null,
      detail: h3Res?.detail ?? 'Not configured (QUANTAFEED_NETTEST_H3)',
    },
    {
      id: 'big_dns',
      label: 'Large DNSSEC (>1,232 B)',
      endpoint: ep.big_dns ?? null,
      outcome: bigDnsRes?.outcome ?? 'not_configured',
      latencyMs: bigDnsRes?.latencyMs ?? null,
      detail: bigDnsRes?.detail ?? 'Not configured (QUANTAFEED_NETTEST_BIG_DNS)',
    },
  ];

  const { verdict, summary } = deriveCliNetworkVerdict(tests);
  let submitted = false;

  if (options.submit) {
    const reportable = tests
      .filter((t) => t.outcome !== 'not_configured')
      .map((t) => ({
        test: t.id,
        outcome: t.outcome,
        latencyMs: t.latencyMs,
      }));
    if (reportable.length > 0) {
      const target = `${options.serverUrl.replace(/\/+$/, '')}/api/nettest`;
      try {
        const res = await fetchImpl(target, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            browserFamily: 'cli',
            browserMajor: 0,
            results: reportable,
          }),
        });
        submitted = res.ok;
      } catch {
        submitted = false;
      }
    }
  }

  return {
    ranAt: new Date().toISOString(),
    verdict,
    summary,
    submitted,
    ...(options.submit ? { submitServer: options.serverUrl } : {}),
    tests,
  };
}

export function renderCliNetworkReport(report: CliNetworkReport): string {
  const verdictStyled =
    report.verdict === 'ready'
      ? style.boldGreen('READY')
      : report.verdict === 'partly'
        ? style.boldYellow('PARTLY READY')
        : report.verdict === 'not_ready'
          ? style.boldRed('NOT READY')
          : style.dim('UNKNOWN / NOT CONFIGURED');

  const lines: string[] = [
    `${style.bold('QuantaFeed Network Post-Quantum Test')} — ${verdictStyled}`,
    style.dim(report.summary),
    '',
    renderBoxTable(
      [
        { header: 'Check', maxWidth: 28 },
        { header: 'Outcome', maxWidth: 16 },
        { header: 'Latency', maxWidth: 10 },
        { header: 'Detail', maxWidth: 46 },
      ],
      report.tests.map((t) => [
        t.label,
        t.outcome === 'ok'
          ? style.boldGreen('OK')
          : t.outcome === 'not_configured'
            ? style.dim('not_configured')
            : style.boldRed(t.outcome),
        t.latencyMs !== null ? `${t.latencyMs} ms` : '—',
        t.detail,
      ]),
    ),
  ];

  if (report.submitServer) {
    lines.push(
      '',
      report.submitted
        ? style.dim(`Anonymous count submitted to ${report.submitServer}/api/nettest (zero PII).`)
        : style.boldYellow(`Could not submit anonymous count to ${report.submitServer}/api/nettest.`),
    );
  }

  return lines.join('\n');
}
