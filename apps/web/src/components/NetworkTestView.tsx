import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Check,
  ChevronRight,
  Copy,
  Cpu,
  Info,
  Play,
  RefreshCw,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
import { useAudience } from '../lib/audience';
import {
  classifyDeviceClass,
  formatBenchMs,
  runDeviceBenchmark,
  type DeviceBenchResult,
} from '../lib/device-bench';
import { copyToClipboard } from '../lib/exporters';
import {
  BROWSER_MLKEM_THRESHOLDS,
  detectBrowserMlkemSupport,
  formatNetworkShareText,
  NETTEST_METADATA,
  NETTEST_ORDER,
  readConfiguredNettestEndpoints,
  runNetworkTests,
  submitAnonymousNettest,
  type NettestEndpointsConfig,
  type NettestRunResult,
  type NettestSingleResult,
} from '../lib/nettest';
import type { AreaTone, StripSegment } from '../lib/report-summary';
import { CheckTiles } from './DoorMap';

interface NetworkTestViewProps {
  onNavigatePath?: (path: string) => void;
}

function outcomeToTone(t: NettestSingleResult): AreaTone {
  if (t.outcome === 'ok') {
    if (t.id === 'h3' && t.quicPending) return 'unknown';
    if (t.id === 'h3' && t.nextHopProtocol && !t.quicConfirmed) return 'warn';
    return 'good';
  }
  if (t.outcome === 'failed_fast' || t.outcome === 'timed_out') return 'bad';
  if (t.outcome === 'unsupported') return 'warn';
  return 'unknown';
}

function outcomeLabel(t: NettestSingleResult, isSimple: boolean): string {
  if (t.id === 'h3' && t.outcome === 'ok' && t.quicPending) {
    return isSimple ? 'Not used yet' : `${t.nextHopProtocol ?? 'h2'} (Alt-Svc pending)`;
  }
  switch (t.outcome) {
    case 'ok':
      return isSimple ? 'Passed' : 'ok';
    case 'failed_fast':
      return isSimple ? 'Blocked quickly' : 'failed_fast (<300 ms)';
    case 'timed_out':
      return isSimple ? 'Timed out (dropped)' : 'timed_out';
    case 'unsupported':
      return isSimple ? 'Not supported yet' : 'unsupported';
    case 'not_configured':
      return isSimple ? 'Not set up' : 'not_configured';
  }
}

function verdictPillClass(verdict: NettestRunResult['verdict']): string {
  if (verdict === 'ready') return 'is-good';
  if (verdict === 'partly') return 'is-warn';
  if (verdict === 'not_ready') return 'is-bad';
  return 'is-unknown';
}

function verdictShortWord(verdict: NettestRunResult['verdict']): string {
  if (verdict === 'ready') return 'Ready';
  if (verdict === 'partly') return 'Partly';
  if (verdict === 'not_ready') return 'Not ready';
  return 'Unknown';
}

type DevMockPreset = 'cf_ready' | 'ready' | 'partly' | 'not_ready';

function buildDevMockEndpoints(preset: Exclude<DevMockPreset, 'cf_ready'>): NettestEndpointsConfig {
  if (preset === 'ready') {
    return {
      pq_only: '/nettest/mock/ok',
      control: '/nettest/mock/ok',
      big_chain: '/nettest/mock/ok',
      h3: '/nettest/mock/ok',
      big_dns: '/nettest/mock/ok',
    };
  }
  if (preset === 'partly') {
    return {
      pq_only: '/nettest/mock/ok',
      control: '/nettest/mock/ok',
      big_chain: '/nettest/mock/fail',
      h3: '/nettest/mock/ok',
      big_dns: '/nettest/mock/ok',
    };
  }
  return {
    pq_only: '/nettest/mock/fail',
    control: '/nettest/mock/ok',
    big_chain: '/nettest/mock/ok',
    h3: '/nettest/mock/ok',
    big_dns: '/nettest/mock/ok',
  };
}

function readDevMockPreset(): DevMockPreset | null {
  const isDev = Boolean((import.meta as unknown as { env?: { DEV?: boolean } }).env?.DEV);
  if (!isDev || typeof window === 'undefined') return null;
  const param = new URLSearchParams(window.location.search).get('mock')?.toLowerCase();
  if (param === 'cf_ready' || param === 'ready' || param === 'partly' || param === 'not_ready') {
    return param;
  }
  return null;
}

export function NetworkTestView({ onNavigatePath }: NetworkTestViewProps) {
  const { isSimple } = useAudience();
  const isDev = Boolean((import.meta as unknown as { env?: { DEV?: boolean } }).env?.DEV);
  const envEndpoints = useMemo(() => readConfiguredNettestEndpoints(), []);
  const envHasAny = useMemo(
    () => NETTEST_ORDER.some((id) => Boolean(envEndpoints[id])),
    [envEndpoints],
  );

  const [devMockPreset, setDevMockPreset] = useState<DevMockPreset | null>(() =>
    readDevMockPreset(),
  );
  const [netLoading, setNetLoading] = useState(false);
  const [netResult, setNetResult] = useState<NettestRunResult | null>(null);
  const [submittedState, setSubmittedState] = useState<'idle' | 'sent' | 'skipped_privacy' | 'skipped_mock'>('idle');

  const [benchLoading, setBenchLoading] = useState(false);
  const [benchResult, setBenchResult] = useState<DeviceBenchResult | null>(null);
  const [benchError, setBenchError] = useState<string | null>(null);
  const [copiedShare, setCopiedShare] = useState(false);
  const [mobilePane, setMobilePane] = useState<'network' | 'speed' | 'info'>('network');

  const benchAbortRef = useRef<AbortController | null>(null);

  const activeEndpoints = useMemo<NettestEndpointsConfig>(() => {
    if (devMockPreset && isDev) {
      return devMockPreset === 'cf_ready' ? {} : buildDevMockEndpoints(devMockPreset);
    }
    return envEndpoints;
  }, [devMockPreset, envEndpoints, isDev]);

  const activeCloudflareTraceUrl = useMemo<string | undefined>(() => {
    if (devMockPreset === 'cf_ready' && isDev) {
      return '/nettest/mock/cf-trace?kex=X25519MLKEM768&http=http/3';
    }
    return undefined;
  }, [devMockPreset, isDev]);

  const browserPreview = useMemo(
    () =>
      detectBrowserMlkemSupport(typeof navigator !== 'undefined' ? navigator.userAgent : ''),
    [],
  );
  const devicePreview = useMemo(() => classifyDeviceClass(), []);

  const executeNetworkTest = useCallback(
    async (
      endpointsToUse: NettestEndpointsConfig,
      isMockRun: boolean,
      traceUrlOverride?: string,
    ) => {
      setNetLoading(true);
      setSubmittedState('idle');
      try {
        const res = await runNetworkTests({
          endpoints: endpointsToUse,
          ...(traceUrlOverride !== undefined ? { cloudflareTraceUrl: traceUrlOverride } : {}),
        });
        setNetResult(res);
        if (isMockRun) {
          setSubmittedState('skipped_mock');
        } else if (res.privacyOptOut) {
          setSubmittedState('skipped_privacy');
        } else if (res.anyConfigured) {
          const sent = await submitAnonymousNettest(res);
          setSubmittedState(sent ? 'sent' : 'idle');
        }
      } finally {
        setNetLoading(false);
      }
    },
    [],
  );

  const executeDeviceBench = useCallback(async () => {
    benchAbortRef.current?.abort();
    const controller = new AbortController();
    benchAbortRef.current = controller;
    setBenchLoading(true);
    setBenchError(null);
    try {
      const res = await runDeviceBenchmark({ signal: controller.signal });
      if (!controller.signal.aborted) {
        setBenchResult(res);
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        setBenchError(err instanceof Error ? err.message : 'Device benchmark failed');
      }
    } finally {
      if (!controller.signal.aborted) {
        setBenchLoading(false);
      }
    }
  }, []);

  const initialBenchStartedRef = useRef(false);

  useEffect(() => {
    let cancelled = false;
    void executeNetworkTest(activeEndpoints, Boolean(devMockPreset), activeCloudflareTraceUrl).then(
      () => {
        if (!cancelled && !initialBenchStartedRef.current) {
          initialBenchStartedRef.current = true;
          void executeDeviceBench();
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [activeEndpoints, activeCloudflareTraceUrl, devMockPreset, executeNetworkTest, executeDeviceBench]);

  useEffect(() => {
    return () => {
      benchAbortRef.current?.abort();
    };
  }, []);

  const hasLiveResults = Boolean(netResult?.anyConfigured);
  const isCloudflareMode = netResult?.mode === 'cloudflare_trace';

  const tileSegments = useMemo<StripSegment[]>(() => {
    if (!netResult) {
      return NETTEST_ORDER.map((id) => ({
        key: id,
        short: isSimple ? NETTEST_METADATA[id].simpleLabel : NETTEST_METADATA[id].label,
        title: NETTEST_METADATA[id].description,
        tone: netLoading ? 'pending' : 'unknown',
      }));
    }
    const visibleTests =
      netResult.mode === 'cloudflare_trace'
        ? netResult.tests.filter((t) => t.outcome !== 'not_configured')
        : netResult.tests;
    return visibleTests.map((t) => ({
      key: t.id,
      short: isSimple ? t.simpleLabel : t.label,
      title: `${t.label}: ${outcomeLabel(t, isSimple)} — ${t.detail}`,
      tone: outcomeToTone(t),
    }));
  }, [netResult, netLoading, isSimple]);

  const handleCopyResult = async () => {
    if (!netResult) return;
    const kemMetric = benchResult?.metrics.find((m) => m.id === 'kem-encaps');
    const sigMetric = benchResult?.metrics.find((m) => m.id === 'sig-verify');
    const benchSummary = benchResult
      ? `Device (${benchResult.device.label}): ML-KEM-768 encaps ${formatBenchMs(kemMetric?.pqMedianMs ?? null, kemMetric?.pqBelowResolution)} vs ${benchResult.kemClassicalBaseline} ${formatBenchMs(kemMetric?.classicalMedianMs ?? null, kemMetric?.classicalBelowResolution)} · ML-DSA-65 verify ${formatBenchMs(sigMetric?.pqMedianMs ?? null, sigMetric?.pqBelowResolution)} vs ${benchResult.sigClassicalBaseline} ${formatBenchMs(sigMetric?.classicalMedianMs ?? null, sigMetric?.classicalBelowResolution)}`
      : undefined;
    const ok = await copyToClipboard(formatNetworkShareText(netResult, benchSummary));
    if (ok) {
      setCopiedShare(true);
      window.setTimeout(() => setCopiedShare(false), 1800);
    }
  };

  const maxBenchMs = useMemo(() => {
    if (!benchResult) return 1;
    let peak = 0.5;
    for (const m of benchResult.metrics) {
      if (m.pqMedianMs !== null && m.pqMedianMs > peak) peak = m.pqMedianMs;
      if (m.classicalMedianMs !== null && m.classicalMedianMs > peak) peak = m.classicalMedianMs;
    }
    return peak;
  }, [benchResult]);

  const verdict = netResult?.verdict ?? 'unknown';

  return (
    <div
      className="area-page-stack nettest-page"
      data-active-pane={mobilePane}
      aria-label="Test your network for post-quantum readiness"
    >
      <div className="page-header-row">
        <div>
          <span className="qf-eyebrow mono">CLIENT-SIDE NETWORK &amp; DEVICE CHECK</span>
          <h1 className="page-h1">Test your network</h1>
          <p className="page-sub">
            {isSimple
              ? 'Check whether your Wi-Fi, VPN, firewall, browser, and device handle post-quantum encryption cleanly.'
              : 'Measure real-world browser and network compatibility with RFC 10024 X25519MLKEM768, HTTP/3 (QUIC), optional custom cert/DNS probes, and local ML-KEM / ML-DSA speed.'}
          </p>
        </div>
        <div className="page-header-actions no-print">
          <button
            type="button"
            className="qf-pill-btn"
            onClick={() =>
              void executeNetworkTest(
                activeEndpoints,
                Boolean(devMockPreset),
                activeCloudflareTraceUrl,
              )
            }
            disabled={netLoading}
          >
            <RefreshCw size={13} strokeWidth={1.8} className={netLoading ? 'spin' : undefined} />
            <span>{netLoading ? 'Testing…' : 'Re-run test'}</span>
          </button>
          <button
            type="button"
            className="qf-pill-btn strong"
            onClick={() => void handleCopyResult()}
            disabled={!netResult}
          >
            {copiedShare ? <Check size={13} strokeWidth={2} /> : <Copy size={13} strokeWidth={1.8} />}
            <span>{copiedShare ? 'Copied result' : 'Copy result'}</span>
          </button>
        </div>
      </div>

      <div className="qf-mobile-seg no-print" role="tablist" aria-label="Network check sections">
        <button
          type="button"
          role="tab"
          aria-selected={mobilePane === 'network'}
          className={`qf-mobile-seg-btn${mobilePane === 'network' ? ' active' : ''}`}
          onClick={() => setMobilePane('network')}
        >
          <span>Network</span>
          {hasLiveResults && (
            <span
              className={`qf-seg-dot is-${verdict === 'ready' ? 'good' : verdict === 'partly' ? 'warn' : verdict === 'not_ready' ? 'bad' : 'unknown'}`}
              aria-hidden="true"
            />
          )}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mobilePane === 'speed'}
          className={`qf-mobile-seg-btn${mobilePane === 'speed' ? ' active' : ''}`}
          onClick={() => setMobilePane('speed')}
        >
          <span>Speed</span>
          {benchLoading && !benchResult && <span className="spinner qf-seg-spin" aria-hidden="true" />}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mobilePane === 'info'}
          className={`qf-mobile-seg-btn${mobilePane === 'info' ? ' active' : ''}`}
          onClick={() => setMobilePane('info')}
        >
          <span>Privacy &amp; CLI</span>
        </button>
      </div>

      {/* 1. VERDICT HERO */}
      <section className={`nettest-hero-card nettest-verdict-${verdict}`} data-mobile-pane="network" aria-live="polite">
        <div className="nettest-hero-top">
          <div className="nettest-hero-left">
            <div className="nettest-hero-kicker">
              <Wifi size={15} strokeWidth={1.9} aria-hidden="true" />
              <span>Your network handles post-quantum:</span>
              <span className={`qf-status-pill ${verdictPillClass(verdict)}`}>
                {netLoading
                  ? 'Testing…'
                  : !hasLiveResults
                    ? 'Test servers not configured'
                    : verdictShortWord(verdict)}
              </span>
            </div>
            <h2 className="nettest-hero-title">
              {netLoading
                ? 'Checking your live post-quantum connection…'
                : !hasLiveResults
                  ? 'Test servers not configured in this environment'
                  : netResult?.verdictHeadline ?? 'Ready to test'}
            </h2>
            <p className="nettest-hero-sub">
              {netLoading
                ? 'Checking negotiated TLS 1.3 key exchange (X25519MLKEM768) and HTTP/3 (QUIC) from your browser.'
                : !hasLiveResults
                  ? isSimple
                    ? 'Live network probes activate automatically behind Cloudflare (or with custom probe servers). Your browser check and local device speed test below still run 100% locally.'
                    : 'Serve behind Cloudflare (auto-reads /cdn-cgi/trace for live kex & http/3) or set VITE_NETTEST_* endpoints (see infra/nettest/README.md). Your browser check and device speed test below run locally.'
                  : netResult?.verdictSummary}
            </p>
          </div>

          <div className="nettest-browser-chip">
            <div className="nettest-browser-chip-label">
              {isCloudflareMode && netResult?.cloudflareTrace?.kex ? 'LIVE TLS & BROWSER' : 'YOUR BROWSER'}
            </div>
            <div className="nettest-browser-chip-val mono">
              {isCloudflareMode && netResult?.cloudflareTrace?.kex
                ? netResult.cloudflareTrace.kex
                : `${browserPreview.family} ${browserPreview.major || '?'}`}
            </div>
            <div className="nettest-browser-chip-note">
              {isCloudflareMode && netResult?.cloudflareTrace
                ? `${browserPreview.family} ${browserPreview.major || '?'} · ${netResult.cloudflareTrace.tls ?? 'TLS'} · ${netResult.cloudflareTrace.http ?? 'https'}`
                : browserPreview.supportsMlkem === true
                  ? 'X25519MLKEM768 on by default'
                  : browserPreview.supportsMlkem === false
                    ? `Needs ${browserPreview.minSupportedMajor}+ for ML-KEM`
                    : 'Inferred via live probe'}
            </div>
          </div>
        </div>

        {/* Dev-only mock selector when local dev server is running without real endpoints */}
        {isDev && !envHasAny && (
          <div className="nettest-dev-mock-bar no-print">
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
              Local dev mock (`/nettest/mock/*`):
            </span>
            {(['cf_ready', 'ready', 'partly', 'not_ready'] as const).map((preset) => (
              <button
                key={preset}
                type="button"
                className={`qf-pill-btn sm${devMockPreset === preset ? ' strong' : ''}`}
                onClick={() => setDevMockPreset(preset)}
              >
                {preset === 'cf_ready'
                  ? 'Simulate CF Edge'
                  : preset === 'ready'
                    ? 'Simulate Ready'
                    : preset === 'partly'
                      ? 'Simulate Partly'
                      : 'Simulate Not ready'}
              </button>
            ))}
            {devMockPreset && (
              <button
                type="button"
                className="qf-pill-btn sm"
                onClick={() => setDevMockPreset(null)}
              >
                Reset unconfigured
              </button>
            )}
          </div>
        )}

        {/* Status tiles — reusing CheckTiles (.door) visual system */}
        <div className="nettest-tiles-wrap">
          <CheckTiles
            segments={tileSegments}
            label="Post-quantum network test checks"
            caption={
              isCloudflareMode
                ? isSimple
                  ? 'Measured live over your connection to Cloudflare (post-quantum TLS + HTTP/3)'
                  : 'Live Cloudflare /cdn-cgi/trace inspection (kex + http + tls; optional big-chain & big-dns probes require custom VPS)'
                : hasLiveResults
                  ? isSimple
                    ? 'Each check tests one way post-quantum encryption can break on a real network'
                    : 'Endpoint probes (closed lock = passed, open lock = failed/dropped, ? = unconfigured)'
                  : 'Live network probes activate automatically behind Cloudflare or with VITE_NETTEST_* endpoints'
            }
          />
        </div>
      </section>

      {/* 2. TECHNICAL RAW TIMINGS & PROTOCOL TABLE (Technical mode, or when endpoints ran) */}
      {!isSimple && netResult && (
        <section
          className="qf-table-card"
          data-mobile-pane="network"
          aria-label="Raw network probe timings and protocols"
        >
          <div className="qf-table-card-head">
            <h2 className="qf-table-card-title">Raw probe timings &amp; nextHopProtocol</h2>
            <span className="cell-muted mono" style={{ fontSize: 12 }}>
              {netResult.cloudflareTrace
                ? `Cloudflare edge trace: kex=${netResult.cloudflareTrace.kex} · ${netResult.cloudflareTrace.tls ?? 'TLS'} · ${netResult.cloudflareTrace.http ?? '?'}`
                : netResult.browser.note}
            </span>
          </div>
          <div className="table-scroll">
            <table className="qf-clean-table">
              <thead>
                <tr>
                  <th>Probe</th>
                  <th>Outcome</th>
                  <th>TLS handshake</th>
                  <th>Total</th>
                  <th>Protocol / KEX</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {netResult.tests.map((t) => {
                  const tone = outcomeToTone(t);
                  return (
                    <tr key={t.id}>
                      <td>
                        <div className="cell-primary-stack">
                          <span className="cell-strong">{t.label}</span>
                          {t.endpointUrl && (
                            <span className="cell-sub mono">{t.endpointUrl}</span>
                          )}
                        </div>
                      </td>
                      <td>
                        <span className={`qf-status-pill is-${tone}`}>
                          {outcomeLabel(t, false)}
                        </span>
                      </td>
                      <td className="mono tabular" style={{ whiteSpace: 'nowrap' }}>
                        {t.handshakeMs !== null ? `${t.handshakeMs.toFixed(1)} ms` : '—'}
                      </td>
                      <td className="mono tabular" style={{ whiteSpace: 'nowrap' }}>
                        {t.totalMs !== null ? `${t.totalMs.toFixed(1)} ms` : '—'}
                      </td>
                      <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                        {t.id === 'pq_only' && t.negotiatedKex ? (
                          <span className={t.outcome === 'ok' ? 'is-good-ink' : undefined}>
                            {t.negotiatedKex}
                          </span>
                        ) : t.nextHopProtocol ? (
                          <span className={t.id === 'h3' && t.quicConfirmed ? 'is-good-ink' : undefined}>
                            {t.nextHopProtocol}
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                        {t.detail}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* 3. DEVICE SPEED TEST (ML-KEM-768 & ML-DSA-65 vs WebCrypto classical) */}
      <section
        className="qf-table-card nettest-bench-card"
        data-mobile-pane="speed"
        aria-label="Post-quantum device speed benchmark"
      >
        <div className="qf-table-card-head">
          <div>
            <h2 className="qf-table-card-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
              <Cpu size={15} strokeWidth={1.8} aria-hidden="true" />
              <span>
                {isSimple ? 'Your device speed: post-quantum vs today' : 'Device crypto speed (ML-KEM-768 & ML-DSA-65 vs WebCrypto)'}
              </span>
            </h2>
            <p className="qf-compat-sub" style={{ marginTop: 2 }}>
              {isSimple
                ? 'Measured locally in your browser (under 2 seconds). Lower milliseconds means faster handshakes and logins.'
                : 'Lazy-loaded @noble/post-quantum (pure JS) batched medians vs native WebCrypto baselines (budget <= 2,000 ms).'}
            </p>
          </div>
          <div className="qf-table-card-meta no-print">
            <span className="qf-status-pill is-unknown mono">{devicePreview.label}</span>
            <button
              type="button"
              className="qf-pill-btn sm"
              onClick={() => void executeDeviceBench()}
              disabled={benchLoading}
            >
              <Play size={12} strokeWidth={2} />
              <span>{benchLoading ? 'Benchmarking…' : 'Re-run speed test'}</span>
            </button>
          </div>
        </div>

        <div className="nettest-bench-body">
          {benchError && (
            <div className="inline-notice">{benchError}</div>
          )}

          {benchLoading && !benchResult && (
            <div className="nettest-bench-loading">
              <span className="spinner" aria-hidden="true" />
              <span>Loading post-quantum module and timing ML-KEM-768 &amp; ML-DSA-65 on your CPU…</span>
            </div>
          )}

          {benchResult && (
            <>
              <div className="nettest-bench-legend">
                <span className="nettest-legend-item">
                  <span className="nettest-legend-swatch is-pq" aria-hidden="true" />
                  <span>Post-quantum (ML-KEM-768 / ML-DSA-65)</span>
                </span>
                <span className="nettest-legend-item">
                  <span className="nettest-legend-swatch is-classical" aria-hidden="true" />
                  <span>
                    Classical WebCrypto ({benchResult.kemClassicalBaseline} / {benchResult.sigClassicalBaseline})
                  </span>
                </span>
                {!isSimple && (
                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginLeft: 'auto' }}>
                    Elapsed {benchResult.totalElapsedMs} ms / {benchResult.budgetMs} ms budget
                    {benchResult.abortedEarly ? ' (capped early on slow CPU)' : ''}
                  </span>
                )}
              </div>

              <div className="nettest-bars-list">
                {benchResult.metrics.map((m) => {
                  const pqPct = m.pqBelowResolution
                    ? 2
                    : m.pqMedianMs !== null
                      ? Math.max(4, Math.min(100, Math.round((m.pqMedianMs / maxBenchMs) * 100)))
                      : 0;
                  const clPct = m.classicalBelowResolution
                    ? 2
                    : m.classicalMedianMs !== null
                      ? Math.max(
                          3,
                          Math.min(100, Math.round((m.classicalMedianMs / maxBenchMs) * 100)),
                        )
                      : 0;

                  return (
                    <div key={m.id} className="nettest-bar-row">
                      <div className="nettest-bar-label">
                        <span className="cell-strong">{m.operation}</span>
                        <span className="cell-sub mono">
                          {m.pqAlgorithm} vs {m.classicalAlgorithm}
                        </span>
                      </div>

                      <div className="nettest-bar-tracks">
                        <div className="nettest-bar-line">
                          <div className="nettest-bar-track">
                            <div
                              className="nettest-bar-fill is-pq"
                              style={{ width: `${pqPct}%` }}
                            />
                          </div>
                          <span className="nettest-bar-val mono tabular">
                            {formatBenchMs(m.pqMedianMs, m.pqBelowResolution)}
                          </span>
                        </div>
                        <div className="nettest-bar-line">
                          <div className="nettest-bar-track">
                            <div
                              className="nettest-bar-fill is-classical"
                              style={{ width: `${clPct}%` }}
                            />
                          </div>
                          <span className="nettest-bar-val mono tabular is-muted">
                            {formatBenchMs(m.classicalMedianMs, m.classicalBelowResolution)}
                          </span>
                        </div>
                      </div>

                      {!isSimple && (
                        <div className="nettest-bar-meta mono tabular">
                          {m.ratio !== null ? `${m.ratio}×` : '—'}
                          <span className="cell-sub">
                            {m.batchSize && m.batchSize > 1
                              ? `${m.samples}×${m.batchSize}`
                              : `n=${m.samples}`}
                          </span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>

              <p className="nettest-bench-footnote">
                <Activity size={13} strokeWidth={1.8} aria-hidden="true" />
                <span>
                  {isSimple
                    ? 'Note: pure JavaScript ML-KEM / ML-DSA runs slower than native browser TLS C/Rust code — real HTTPS handshakes are even faster.'
                    : 'Note: @noble/post-quantum runs in pure JS while WebCrypto executes native BoringSSL/NSS/CommonCrypto; native browser TLS 1.3 X25519MLKEM768 adds < 1 ms CPU overhead.'}
                </span>
              </p>
            </>
          )}
        </div>
      </section>

      {/* 4. COLLAPSIBLE "WHAT WE COLLECT" PRIVACY DISCLOSURE */}
      <details className="qf-details-box" data-mobile-pane="info">
        <summary className="qf-details-summary">
          <ChevronRight size={14} strokeWidth={1.8} className="qf-details-caret" aria-hidden="true" />
          <ShieldCheck size={14} strokeWidth={1.8} style={{ color: 'var(--status-cnsa2-fg)' }} aria-hidden="true" />
          <span>What we collect (anonymous aggregate counts only)</span>
          {netResult?.privacyOptOut && (
            <span className="qf-status-pill is-good" style={{ marginLeft: 'auto' }}>
              GPC / DNT active — submission skipped
            </span>
          )}
          {!netResult?.privacyOptOut && submittedState === 'sent' && (
            <span className="qf-status-pill is-unknown" style={{ marginLeft: 'auto' }}>
              Anonymous count recorded
            </span>
          )}
        </summary>
        <div className="qf-details-body nettest-privacy-body">
          <p>
            When live checks run (via same-origin Cloudflare <code>/cdn-cgi/trace</code> or custom
            probe endpoints) and your browser does not send{' '}
            <code>Global Privacy Control (GPC)</code> or <code>Do Not Track (DNT)</code>, this page
            posts a single anonymous counter increment to <code>POST /api/nettest</code> containing
            ONLY:
          </p>
          <ul className="nettest-privacy-list">
            <li>
              <strong>UTC calendar day</strong> (<code>YYYY-MM-DD</code> — no clock time or exact timestamp)
            </li>
            <li>
              <strong>Two-letter country code</strong> from the edge <code>CF-IPCountry</code> header, or{' '}
              <code>zz</code> if unavailable
            </li>
            <li>
              <strong>Browser family &amp; major version</strong> (e.g. <code>chrome/131</code> — never the raw User-Agent string)
            </li>
            <li>
              <strong>Test name, outcome &amp; coarse latency bucket</strong> (e.g.{' '}
              <code>pq_only · ok · 50-150ms</code>)
            </li>
          </ul>
          <p>
            <strong>Never stored:</strong> IP addresses, cookies, device IDs, raw User-Agent
            strings, exact timestamps, or device CPU/RAM specs. When reading{' '}
            <code>/cdn-cgi/trace</code>, your browser extracts only <code>kex</code>,{' '}
            <code>http</code>, and <code>tls</code> and discards <code>ip</code>,{' '}
            <code>uag</code>, and <code>ts</code> immediately in memory. Public summaries (
            <code>GET /api/nettest/summary</code>) suppress every bucket with fewer than{' '}
            <strong>20 observations (k ≥ 20)</strong>.
          </p>
          {!isSimple && (
            <p className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
              Verified browser X25519MLKEM768 thresholds: Chrome {BROWSER_MLKEM_THRESHOLDS.chrome.desktop}+,
              Edge {BROWSER_MLKEM_THRESHOLDS.edge.desktop}+, Opera {BROWSER_MLKEM_THRESHOLDS.opera.desktop}+,
              Firefox {BROWSER_MLKEM_THRESHOLDS.firefox.desktop}+ desktop / {BROWSER_MLKEM_THRESHOLDS.firefox.android}+ Android,
              Safari {BROWSER_MLKEM_THRESHOLDS.safari.desktop}+ (iOS/macOS 26+).
            </p>
          )}
        </div>
      </details>

      {/* 5. CLI & SIZE-LIMITS CROSS-LINKS */}
      <section className="qf-compat-card no-print" data-mobile-pane="info" aria-label="Related post-quantum tools">
        <div className="qf-compat-head">
          <div>
            <h2 className="qf-compat-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
              <Info size={15} strokeWidth={1.8} aria-hidden="true" />
              <span>Test from the terminal or check server size limits</span>
            </h2>
            <p className="qf-compat-sub">
              Run <code>npx quantafeed-pqc-scan network</code> from CI, VPNs, or corporate networks
              to send raw PQ-only and classical TLS ClientHellos directly from your shell.
            </p>
          </div>
          {onNavigatePath && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              <button
                type="button"
                className="qf-pill-btn sm"
                onClick={() => onNavigatePath('/guides/pqc-size-limits-what-breaks')}
              >
                PQC size limits guide →
              </button>
              <button
                type="button"
                className="qf-pill-btn sm"
                onClick={() => onNavigatePath('/verify')}
              >
                Pre-cutover verifiers →
              </button>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
