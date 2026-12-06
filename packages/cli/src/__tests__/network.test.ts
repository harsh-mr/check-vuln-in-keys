import { describe, expect, it } from 'vitest';
import type { LocalAndRepoAudit } from '@quantafeed/core';
import { DEFAULT_NETWORK_SUBMIT_SERVER_URL, parseCliArgs } from '../args.js';
import { runCli, startLocalUiServer } from '../index.js';
import {
  DEFAULT_CLI_NETTEST_HOST,
  deriveCliNetworkVerdict,
  resolveCliNettestEndpoints,
} from '../network-cmd.js';

function createCaptureIo(fetchImpl?: typeof fetch) {
  const stdout: string[] = [];
  const stderr: string[] = [];
  return {
    io: {
      stdout: (line: string) => stdout.push(line),
      stderr: (line: string) => stderr.push(line),
      fetchImpl,
    },
    getStdout: () => stdout.join('\n'),
    getStderr: () => stderr.join('\n'),
  };
}

describe('CLI `quantafeed network` command & local-ui-server consistency', () => {
  it('parses network flags cleanly, defaults to quantafeed.com when unconfigured, and keeps --submit OFF by default', () => {
    const def = parseCliArgs(['network']);
    expect(def.command).toBe('network');
    expect(def.submit).toBe(false);
    expect(def.serverExplicit).toBe(false);
    expect(def.errors).toEqual([]);

    // Zero-config default when neither flags nor QUANTAFEED_NETTEST_* env vars are set
    const zeroConfig = resolveCliNettestEndpoints({}, {});
    expect(zeroConfig).toEqual({
      pq_only: DEFAULT_CLI_NETTEST_HOST,
      control: DEFAULT_CLI_NETTEST_HOST,
      big_chain: undefined,
      h3: undefined,
      big_dns: undefined,
    });

    // Passing any explicit endpoint preserves only explicit endpoints (no surprise defaults)
    const explicitOnly = resolveCliNettestEndpoints({ big_chain: 'https://big.example.com' }, {});
    expect(explicitOnly.big_chain).toBe('https://big.example.com');
    expect(explicitOnly.pq_only).toBeUndefined();
    expect(explicitOnly.control).toBeUndefined();

    const full = parseCliArgs([
      'network',
      '--json',
      '--submit',
      '--server',
      'http://127.0.0.1:4555/',
      '--pq-only',
      'https://pq.example.com',
      '--control',
      'https://ctrl.example.com',
      '--big-chain',
      'https://big.example.com',
      '--h3',
      'https://h3.example.com',
      '--big-dns',
      'https://dns.example.com',
    ]);
    expect(full).toMatchObject({
      command: 'network',
      json: true,
      submit: true,
      server: 'http://127.0.0.1:4555',
      serverExplicit: true,
      pqOnly: 'https://pq.example.com',
      control: 'https://ctrl.example.com',
      bigChain: 'https://big.example.com',
      h3: 'https://h3.example.com',
      bigDns: 'https://dns.example.com',
    });

    const resolved = resolveCliNettestEndpoints(
      { pq_only: 'https://flag.example' },
      {
        QUANTAFEED_NETTEST_PQ_ONLY: 'https://env.example',
        QUANTAFEED_NETTEST_CONTROL: 'https://env-ctrl.example',
      },
    );
    expect(resolved.pq_only).toBe('https://flag.example');
    expect(resolved.control).toBe('https://env-ctrl.example');
  });

  it('does NOT submit by default, and submits anonymous counts to default http://localhost:3001 when --submit is set', async () => {
    const calls: Array<{ url: string; method: string; body?: string }> = [];
    const mockFetch = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({
        url: String(url),
        method: init?.method ?? 'GET',
        body: typeof init?.body === 'string' ? init.body : undefined,
      });
      return new Response('{"ok":true}', { status: 200 });
    }) as typeof fetch;

    // 1. Without --submit: fetches big-chain probe, NEVER posts to /api/nettest
    const capNoSubmit = createCaptureIo(mockFetch);
    const code1 = await runCli(
      ['network', '--big-chain', 'https://big.example.com', '--json'],
      capNoSubmit.io,
    );
    expect(code1).toBe(0);
    const out1 = JSON.parse(capNoSubmit.getStdout()) as { submitted: boolean };
    expect(out1.submitted).toBe(false);
    expect(calls.some((c) => c.url.includes('/api/nettest'))).toBe(false);

    // 2. With --submit: posts anonymous count payload to http://localhost:3001/api/nettest
    calls.length = 0;
    const capSubmit = createCaptureIo(mockFetch);
    const code2 = await runCli(
      ['network', '--big-chain', 'https://big.example.com', '--submit', '--json'],
      capSubmit.io,
    );
    expect(code2).toBe(0);
    const out2 = JSON.parse(capSubmit.getStdout()) as { submitted: boolean; submitServer?: string };
    expect(out2.submitted).toBe(true);
    expect(out2.submitServer).toBe(DEFAULT_NETWORK_SUBMIT_SERVER_URL);

    const postCall = calls.find((c) => c.method === 'POST' && c.url.endsWith('/api/nettest'));
    expect(postCall).toBeDefined();
    expect(postCall!.url).toBe('http://localhost:3001/api/nettest');
    const submittedBody = JSON.parse(postCall!.body!) as {
      browserFamily: string;
      browserMajor: number;
      results: Array<{ test: string; outcome: string }>;
    };
    expect(submittedBody.browserFamily).toBe('cli');
    expect(submittedBody.browserMajor).toBe(0);
    expect(submittedBody.results).toEqual([
      expect.objectContaining({ test: 'big_chain', outcome: 'ok' }),
    ]);
  });

  it('derives CLI network verdicts accurately', () => {
    expect(
      deriveCliNetworkVerdict([
        { id: 'pq_only', label: 'PQ', endpoint: 'a', outcome: 'ok', latencyMs: 40, detail: '' },
        { id: 'control', label: 'C', endpoint: 'b', outcome: 'ok', latencyMs: 30, detail: '' },
      ]).verdict,
    ).toBe('ready');

    expect(
      deriveCliNetworkVerdict([
        { id: 'pq_only', label: 'PQ', endpoint: 'a', outcome: 'timed_out', latencyMs: 6000, detail: '' },
        { id: 'control', label: 'C', endpoint: 'b', outcome: 'ok', latencyMs: 30, detail: '' },
      ]).verdict,
    ).toBe('not_ready');

    expect(
      deriveCliNetworkVerdict([
        { id: 'pq_only', label: 'PQ', endpoint: 'a', outcome: 'ok', latencyMs: 40, detail: '' },
        { id: 'big_chain', label: 'B', endpoint: 'b', outcome: 'failed_fast', latencyMs: 50, detail: '' },
      ]).verdict,
    ).toBe('partly');
  });

  it('returns consistent 404 JSON on /api/nettest routes in CLI local-ui-server', async () => {
    const sampleAudit: LocalAndRepoAudit = {
      scannedAt: '2026-12-05T12:00:00.000Z',
      targetLabel: 'local-project',
      source: 'cli_local',
      privacyGuarantee: 'Offline by default · Private keys NEVER read',
      tools: [],
      sshKeys: [],
      codeFindings: [],
      filesScanned: 1,
      verdict: 'RFC_10024_HYBRID',
    };
    const started = await startLocalUiServer({ port: 0, host: '127.0.0.1', localPreload: sampleAudit });
    try {
      const postRes = await fetch(`${started.url}/api/nettest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      expect(postRes.status).toBe(404);
      const getRes = await fetch(`${started.url}/api/nettest/summary`);
      expect(getRes.status).toBe(404);
    } finally {
      await started.close();
    }
  });
});
