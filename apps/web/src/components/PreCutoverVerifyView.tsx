import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Globe,
  KeyRound,
  Mail,
  ShieldCheck,
  Sparkles,
  Terminal,
  XCircle,
} from 'lucide-react';
import {
  formatDkimDnsRecords,
  validateDkimPublicKeyInput,
  type CutoverCheckItem,
  type CutoverStatus,
  type DkimCutoverVerifyResult,
  type DkimProviderFormatEntry,
  type JwksRolloverVerifyResult,
  type TlsCutoverVerifyResult,
} from '@quantafeed/core/browser';
import { fetchVerifyDkim, fetchVerifyJwks, fetchVerifyTls } from '../lib/api';
import { copyToClipboard } from '../lib/exporters';

export type VerifyTabId = 'tls' | 'dkim' | 'jwks';

interface PreCutoverVerifyViewProps {
  initialTab?: VerifyTabId;
  initialDomain?: string;
  initialProd?: string;
  initialTarget?: string;
  onScanDomain?: (domain: string) => void;
  onNavigatePath?: (path: string) => void;
}

const SAMPLE_DKIM_RSA2048_PEM = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv3z4Q7H2v5eM8fK6Y1xB
hV9N1cG8L5k6zP9t2W7u5R1a4S8d6F3g2H9j1K4l7M2n5P8q3R6s9T1v4W7x2Y5z
8A1b4C7d2E5f8G3h6J9k2L5m8N1p4Q7r2S5t8U1v4W7x2Y5z8A1b4C7d2E5f8G3h
6J9k2L5m8N1p4Q7r2S5t8U1v4W7x2Y5z8A1b4C7d2E5f8G3h6J9k2L5m8N1p4Q7r
2S5t8U1v4W7x2Y5z8A1b4C7d2E5f8G3h6J9k2L5m8N1p4Q7r2S5t8U1v4W7x2Y5z
8A1b4C7d2E5f8G3h6J9k2L5m8N1p4Q7r2S5t8U1v4W7x2Y5z8A1b4C7d2E5f8G3h
IwIDAQAB
-----END PUBLIC KEY-----`;

function StatusPill({ status }: { status: CutoverStatus }) {
  const label =
    status === 'safe_to_switch'
      ? 'Safe to switch'
      : status === 'warning'
        ? 'Ready with caveats'
        : 'Blocked — fix first';
  const tone = status === 'safe_to_switch' ? 'pass' : status === 'warning' ? 'warn' : 'fail';
  return <span className={`qf-cutover-pill tone-${tone} mono`}>{label}</span>;
}

function ChecksList({ checks }: { checks: CutoverCheckItem[] }) {
  return (
    <div className="qf-cutover-checks">
      {checks.map((c) => (
        <div key={c.id} className={`qf-cutover-check status-${c.status}`}>
          <div className="qf-cutover-check-head">
            {c.status === 'pass' ? (
              <CheckCircle2 size={14} strokeWidth={2} className="qf-proof-ic-pass" aria-hidden="true" />
            ) : c.status === 'warn' ? (
              <AlertTriangle size={14} strokeWidth={2} className="qf-proof-ic-warn" aria-hidden="true" />
            ) : (
              <XCircle size={14} strokeWidth={2} className="qf-proof-ic-fail" aria-hidden="true" />
            )}
            <strong>{c.label}</strong>
          </div>
          <p className="qf-cutover-check-detail">{c.detail}</p>
        </div>
      ))}
    </div>
  );
}

export function PreCutoverVerifyView({
  initialTab = 'tls',
  initialDomain = '',
  initialProd = '',
  initialTarget = '',
  onScanDomain,
  onNavigatePath,
}: PreCutoverVerifyViewProps) {
  const [activeTab, setActiveTab] = useState<VerifyTabId>(initialTab);

  // Tab 1: TLS Staging vs Prod state
  const [stagingHost, setStagingHost] = useState('');
  const [prodHost, setProdHost] = useState(initialProd || initialDomain);
  const [tlsLoading, setTlsLoading] = useState(false);
  const [tlsError, setTlsError] = useState<string | null>(null);
  const [tlsResult, setTlsResult] = useState<TlsCutoverVerifyResult | null>(null);

  // Tab 2: DKIM Public-Key Splitter + Live Selector Verifier state
  const [dkimDomain, setDkimDomain] = useState(initialDomain);
  const [dkimSelector, setDkimSelector] = useState('s202612');
  const [dkimPublicKeyInput, setDkimPublicKeyInput] = useState('');
  const [dkimProviderTab, setDkimProviderTab] = useState<DkimProviderFormatEntry['id']>('cloudflare');
  const [dkimLoading, setDkimLoading] = useState(false);
  const [dkimError, setDkimError] = useState<string | null>(null);
  const [dkimResult, setDkimResult] = useState<DkimCutoverVerifyResult | null>(null);

  // Tab 3: JWKS Dual-Key Rollover state
  const [jwksTarget, setJwksTarget] = useState(initialTarget || initialDomain);
  const [oldKid, setOldKid] = useState('');
  const [newKid, setNewKid] = useState('');
  const [jwksLoading, setJwksLoading] = useState(false);
  const [jwksError, setJwksError] = useState<string | null>(null);
  const [jwksResult, setJwksResult] = useState<JwksRolloverVerifyResult | null>(null);

  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (initialDomain) {
      setDkimDomain(initialDomain);
      if (!prodHost) setProdHost(initialDomain);
      if (!jwksTarget) setJwksTarget(initialDomain);
    }
    if (initialProd) setProdHost(initialProd);
    if (initialTarget) setJwksTarget(initialTarget);
  }, [initialDomain, initialProd, initialTarget]);

  const dkimValidation = useMemo(() => {
    if (!dkimPublicKeyInput.trim()) return null;
    return validateDkimPublicKeyInput(dkimPublicKeyInput);
  }, [dkimPublicKeyInput]);

  const dkimFormatted = useMemo(() => {
    if (!dkimValidation?.ok) return null;
    return formatDkimDnsRecords({
      domain: dkimDomain || 'example.com',
      selector: dkimSelector || 's202612',
      validation: dkimValidation,
    });
  }, [dkimDomain, dkimSelector, dkimValidation]);

  const activeDkimFormat = useMemo(
    () => dkimFormatted?.formats.find((f) => f.id === dkimProviderTab) ?? dkimFormatted?.formats[0] ?? null,
    [dkimFormatted, dkimProviderTab],
  );

  const handleCopy = async (id: string, text: string) => {
    if (await copyToClipboard(text)) {
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1800);
    }
  };

  const runTlsVerify = async (e?: FormEvent, demo = false) => {
    e?.preventDefault();
    if (!demo && !stagingHost.trim()) {
      setTlsError('Enter a staging or canary hostname (e.g. staging.example.com).');
      return;
    }
    setTlsLoading(true);
    setTlsError(null);
    try {
      const res = await fetchVerifyTls(stagingHost, prodHost, demo);
      setTlsResult(res);
      if (demo) {
        setStagingHost(res.stagingHost);
        setProdHost(res.prodHost ?? '');
      }
    } catch (err) {
      setTlsError(err instanceof Error ? err.message : 'TLS verification failed.');
    } finally {
      setTlsLoading(false);
    }
  };

  const runDkimVerify = async (e?: FormEvent, demo = false) => {
    e?.preventDefault();
    if (!demo && (!dkimDomain.trim() || !dkimSelector.trim())) {
      setDkimError('Enter both domain and selector (e.g. example.com + s202612).');
      return;
    }
    setDkimLoading(true);
    setDkimError(null);
    try {
      const expectedSha = dkimValidation?.ok ? dkimValidation.keySha256 : undefined;
      const res = await fetchVerifyDkim(dkimDomain, dkimSelector, expectedSha, demo);
      setDkimResult(res);
      if (demo) {
        setDkimDomain(res.domain);
        setDkimSelector(res.selector);
      }
    } catch (err) {
      setDkimError(err instanceof Error ? err.message : 'Live DNS verification failed.');
    } finally {
      setDkimLoading(false);
    }
  };

  const runJwksVerify = async (e?: FormEvent, demo = false) => {
    e?.preventDefault();
    if (!demo && !jwksTarget.trim()) {
      setJwksError('Enter your auth domain (e.g. auth.example.com) or direct https://.../jwks.json URL.');
      return;
    }
    setJwksLoading(true);
    setJwksError(null);
    try {
      const res = await fetchVerifyJwks(jwksTarget, oldKid, newKid, demo);
      setJwksResult(res);
      if (demo) {
        setJwksTarget(res.target);
        setOldKid(res.expectedOldKid ?? '');
        setNewKid(res.expectedNewKid ?? '');
      }
    } catch (err) {
      setJwksError(err instanceof Error ? err.message : 'JWKS verification failed.');
    } finally {
      setJwksLoading(false);
    }
  };

  return (
    <div className="qf-verify-page">
      <header className="qf-verify-hero">
        <div className="qf-verify-badge mono">
          <ShieldCheck size={13} strokeWidth={2} />
          <span>ZERO-TRUST · PUBLIC ENDPOINTS &amp; PUBLIC KEYS ONLY</span>
        </div>
        <h1 className="page-h1">Safe to switch? Pre-cutover live verifiers</h1>
        <p className="page-sub">
          Verify your post-quantum or CNSA upgrade against real staging endpoints, live DNS, and
          public JWKS <strong>before</strong> cutting over production — no visitor scripts, no log
          uploads, and no private keys ever touch our servers.
        </p>

        <div className="qf-verify-tabs" role="tablist" aria-label="Pre-cutover verifiers">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'tls'}
            className={`qf-verify-tab${activeTab === 'tls' ? ' active' : ''}`}
            onClick={() => setActiveTab('tls')}
          >
            <Globe size={14} strokeWidth={1.8} />
            <span>1. Staging vs. Prod TLS</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'dkim'}
            className={`qf-verify-tab${activeTab === 'dkim' ? ' active' : ''}`}
            onClick={() => setActiveTab('dkim')}
          >
            <Mail size={14} strokeWidth={1.8} />
            <span>2. DKIM Splitter &amp; Live Check</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'jwks'}
            className={`qf-verify-tab${activeTab === 'jwks' ? ' active' : ''}`}
            onClick={() => setActiveTab('jwks')}
          >
            <KeyRound size={14} strokeWidth={1.8} />
            <span>3. JWKS Zero-Logout Rollover</span>
          </button>
        </div>
      </header>

      {/* ================================================================= */}
      {/* TAB 1: STAGING VS PROD TLS PRE-CUTOVER VERIFIER                   */}
      {/* ================================================================= */}
      {activeTab === 'tls' && (
        <section className="qf-verify-panel" aria-label="Staging versus Production TLS verifier">
          <form className="qf-verify-form" onSubmit={(e) => void runTlsVerify(e, false)}>
            <div className="qf-verify-fields">
              <label className="qf-field">
                <span className="qf-field-label">Staging / Canary Host (Required)</span>
                <input
                  type="text"
                  className="qf-input mono"
                  placeholder="staging.acme.com"
                  value={stagingHost}
                  onChange={(e) => setStagingHost(e.target.value)}
                />
              </label>
              <label className="qf-field">
                <span className="qf-field-label">Current Production Host (Optional diff)</span>
                <input
                  type="text"
                  className="qf-input mono"
                  placeholder="api.acme.com"
                  value={prodHost}
                  onChange={(e) => setProdHost(e.target.value)}
                />
              </label>
            </div>
            <div className="qf-verify-form-actions">
              <button type="submit" className="qf-primary-btn" disabled={tlsLoading}>
                {tlsLoading ? 'Probing live TLS…' : 'Verify TLS Cutover'}
              </button>
              <button
                type="button"
                className="qf-pill-btn"
                disabled={tlsLoading}
                onClick={() => void runTlsVerify(undefined, true)}
              >
                <Sparkles size={12} strokeWidth={1.8} />
                <span>Try sample (staging vs prod)</span>
              </button>
            </div>
          </form>

          {tlsError && <div className="qf-verify-error">{tlsError}</div>}

          {tlsResult && (
            <div className="qf-verify-result">
              <div className="qf-verify-result-head">
                <div>
                  <div className="qf-verify-result-title-row">
                    <h2 className="qf-verify-result-title mono">
                      {tlsResult.stagingHost}
                      {tlsResult.prodHost ? ` vs ${tlsResult.prodHost}` : ''}
                    </h2>
                    <StatusPill status={tlsResult.status} />
                  </div>
                  <p className="qf-verify-result-summary">{tlsResult.summary}</p>
                </div>
                <div className="qf-verify-result-actions">
                  <button
                    type="button"
                    className="qf-pill-btn"
                    onClick={() => void handleCopy('tls-md', tlsResult.markdownProof)}
                  >
                    {copiedId === 'tls-md' ? <Check size={12} /> : <Copy size={12} />}
                    <span>{copiedId === 'tls-md' ? 'Copied PR proof' : 'Copy PR proof'}</span>
                  </button>
                  {onScanDomain && (
                    <button
                      type="button"
                      className="qf-pill-btn"
                      onClick={() => onScanDomain(tlsResult.stagingHost)}
                    >
                      <span>Full domain scan</span>
                    </button>
                  )}
                </div>
              </div>

              <div className="qf-verify-metrics">
                <div className="qf-verify-metric">
                  <span className="qf-verify-metric-label">ML-KEM Group</span>
                  <strong className="mono">{tlsResult.mlkemGroup ?? 'Not negotiated'}</strong>
                </div>
                <div className="qf-verify-metric">
                  <span className="qf-verify-metric-label">Classical Fallback</span>
                  <strong className="mono">
                    {tlsResult.classicalFallbackOk
                      ? `OK (${tlsResult.classicalFallbackGroup ?? 'TLS 1.3'})`
                      : 'Failed'}
                  </strong>
                </div>
                <div className="qf-verify-metric">
                  <span className="qf-verify-metric-label">Middlebox Check</span>
                  <strong className="mono">{tlsResult.middleboxClean ? 'Clean' : 'Drop detected'}</strong>
                </div>
                <div className="qf-verify-metric">
                  <span className="qf-verify-metric-label">Cert Chain vs IW10</span>
                  <strong className="mono">
                    {tlsResult.staging.cert?.sizeBudget
                      ? `${tlsResult.staging.cert.sizeBudget.chainWireBytes.toLocaleString('en-US')} B (${tlsResult.fitsIw10WithMlkem ? 'fits 14.6 KB' : 'over 14.6 KB'})`
                      : '—'}
                  </strong>
                </div>
              </div>

              <ChecksList checks={tlsResult.checks} />

              <div className="qf-verify-cli-tip mono">
                <Terminal size={13} />
                <span>
                  CLI equivalent:{' '}
                  <code>
                    npx quantafeed-pqc-scan verify tls {tlsResult.stagingHost}
                    {tlsResult.prodHost ? ` --prod ${tlsResult.prodHost}` : ''} --markdown
                  </code>
                </span>
              </div>
            </div>
          )}
        </section>
      )}

      {/* ================================================================= */}
      {/* TAB 2: DKIM 255-BYTE PUBLIC-KEY SPLITTER + LIVE SELECTOR CHECK    */}
      {/* ================================================================= */}
      {activeTab === 'dkim' && (
        <section className="qf-verify-panel" aria-label="DKIM public-key splitter and live verifier">
          {/* Step A: Public-Key Only 255-byte Splitter */}
          <div className="qf-verify-subcard">
            <div className="qf-verify-subhead">
              <div>
                <h2 className="qf-verify-subtitle">Step 1 — Format your public key into 255-byte DNS chunks</h2>
                <p className="qf-verify-subtext">
                  Generate your keypair locally on your own server or HSM (never in a website), then
                  paste <strong>only the public key</strong> (<code>-----BEGIN PUBLIC KEY-----</code>{' '}
                  or existing <code>v=DKIM1; p=...</code>) below. Private keys are blocked automatically.
                </p>
              </div>
              <button
                type="button"
                className="qf-pill-btn"
                onClick={() => {
                  setDkimDomain(dkimDomain || 'acme.example');
                  setDkimSelector(dkimSelector || 's202612');
                  setDkimPublicKeyInput(SAMPLE_DKIM_RSA2048_PEM);
                }}
              >
                <Sparkles size={12} />
                <span>Load sample public key</span>
              </button>
            </div>

            <div className="qf-verify-fields">
              <label className="qf-field">
                <span className="qf-field-label">Domain</span>
                <input
                  type="text"
                  className="qf-input mono"
                  placeholder="acme.com"
                  value={dkimDomain}
                  onChange={(e) => setDkimDomain(e.target.value)}
                />
              </label>
              <label className="qf-field">
                <span className="qf-field-label">New Selector (never overwrite live selector in place)</span>
                <input
                  type="text"
                  className="qf-input mono"
                  placeholder="s202612"
                  value={dkimSelector}
                  onChange={(e) => setDkimSelector(e.target.value)}
                />
              </label>
            </div>

            <label className="qf-field" style={{ marginTop: 12 }}>
              <span className="qf-field-label">
                Public Key PEM or existing DKIM TXT (optional — needed for chunk formatting &amp; SHA-256 match)
              </span>
              <textarea
                rows={4}
                className="qf-textarea mono"
                placeholder="-----BEGIN PUBLIC KEY-----&#10;MIIBojANBgkqhkiG9w0BAQEFAAOCAY8A...&#10;-----END PUBLIC KEY-----"
                value={dkimPublicKeyInput}
                onChange={(e) => setDkimPublicKeyInput(e.target.value)}
              />
            </label>

            {!dkimPublicKeyInput.trim() && (
              <div className="qf-verify-local-cmd">
                <div className="qf-verify-local-cmd-head mono">
                  <span>Need a fresh RSA-3072 key? Generate it locally on your machine:</span>
                  <button
                    type="button"
                    className="qf-pill-btn"
                    onClick={() =>
                      void handleCopy(
                        'dkim-gen',
                        `openssl genrsa -out dkim-${dkimSelector || 's202612'}.private.pem 3072\nopenssl pkey -in dkim-${dkimSelector || 's202612'}.private.pem -pubout -out dkim-${dkimSelector || 's202612'}.public.pem`,
                      )
                    }
                  >
                    {copiedId === 'dkim-gen' ? <Check size={12} /> : <Copy size={12} />}
                    <span>{copiedId === 'dkim-gen' ? 'Copied' : 'Copy OpenSSL cmd'}</span>
                  </button>
                </div>
                <pre className="qf-code-pre mono">
                  {`openssl genrsa -out dkim-${dkimSelector || 's202612'}.private.pem 3072\nopenssl pkey -in dkim-${dkimSelector || 's202612'}.private.pem -pubout -out dkim-${dkimSelector || 's202612'}.public.pem`}
                </pre>
              </div>
            )}

            {dkimValidation && !dkimValidation.ok && (
              <div className="qf-verify-error">
                <strong>{dkimValidation.privateKeyBlocked ? 'Private Key Shield: ' : 'Invalid public key: '}</strong>
                {dkimValidation.error}
              </div>
            )}

            {dkimFormatted && activeDkimFormat && (
              <div className="qf-dkim-formatted">
                <div className="qf-dkim-meta-row mono">
                  <span className="qf-cutover-pill tone-pass">
                    Valid {dkimFormatted.keyType.toUpperCase()}-{dkimFormatted.keyBits}
                  </span>
                  <span>
                    {dkimFormatted.split.chunkCount} chunk{dkimFormatted.split.chunkCount === 1 ? '' : 's'} (
                    {dkimFormatted.split.chunkByteLengths.join(' + ')} B = {dkimFormatted.split.totalBytes} B)
                  </span>
                  <span>~{dkimFormatted.split.estimatedDnsResponseBytes} / 1,232 B UDP</span>
                  <span title={dkimFormatted.keySha256}>
                    SHA-256: {dkimFormatted.keySha256.slice(0, 16)}…
                  </span>
                </div>

                {dkimValidation?.warning && (
                  <div className="qf-verify-warn-banner">
                    <AlertTriangle size={14} />
                    <span>{dkimValidation.warning}</span>
                  </div>
                )}

                <div className="qf-provider-tabs" role="tablist" aria-label="DNS provider format">
                  {dkimFormatted.formats.map((fmt) => (
                    <button
                      key={fmt.id}
                      type="button"
                      role="tab"
                      aria-selected={activeDkimFormat.id === fmt.id}
                      className={`qf-provider-tab${activeDkimFormat.id === fmt.id ? ' active' : ''}`}
                      onClick={() => setDkimProviderTab(fmt.id)}
                    >
                      {fmt.label}
                    </button>
                  ))}
                </div>

                <div className="qf-provider-box">
                  <div className="qf-provider-box-head mono">
                    <span>
                      Record: <strong>{activeDkimFormat.recordName}</strong> (TXT)
                    </span>
                    <button
                      type="button"
                      className="qf-pill-btn"
                      onClick={() => void handleCopy(`dkim-${activeDkimFormat.id}`, activeDkimFormat.content)}
                    >
                      {copiedId === `dkim-${activeDkimFormat.id}` ? <Check size={12} /> : <Copy size={12} />}
                      <span>{copiedId === `dkim-${activeDkimFormat.id}` ? 'Copied' : 'Copy record'}</span>
                    </button>
                  </div>
                  <pre className="qf-code-pre mono">{activeDkimFormat.content}</pre>
                  <p className="qf-provider-note">{activeDkimFormat.note}</p>
                </div>
              </div>
            )}
          </div>

          {/* Step B: Live DNS Post-Publish Verifier */}
          <form className="qf-verify-subcard" onSubmit={(e) => void runDkimVerify(e, false)}>
            <div className="qf-verify-subhead">
              <div>
                <h2 className="qf-verify-subtitle">Step 2 — Verify live DNS before switching mail signing</h2>
                <p className="qf-verify-subtext">
                  Queries <code>{`${dkimSelector || '<selector>'}._domainkey.${dkimDomain || '<domain>'}`}</code>{' '}
                  live, checks RFC 1035 chunk reassembly and key bits, and confirms exact SHA-256
                  match if you pasted your public key in Step 1.
                </p>
              </div>
            </div>

            <div className="qf-verify-form-actions">
              <button type="submit" className="qf-primary-btn" disabled={dkimLoading}>
                {dkimLoading ? 'Checking live DNS…' : 'Verify Live DKIM Selector'}
              </button>
              <button
                type="button"
                className="qf-pill-btn"
                disabled={dkimLoading}
                onClick={() => void runDkimVerify(undefined, true)}
              >
                <Sparkles size={12} />
                <span>Try sample (RSA-3072 split TXT)</span>
              </button>
            </div>

            {dkimError && <div className="qf-verify-error">{dkimError}</div>}

            {dkimResult && (
              <div className="qf-verify-result" style={{ marginTop: 14 }}>
                <div className="qf-verify-result-head">
                  <div>
                    <div className="qf-verify-result-title-row">
                      <h3 className="qf-verify-result-title mono">{dkimResult.recordName}</h3>
                      <StatusPill status={dkimResult.status} />
                    </div>
                    <p className="qf-verify-result-summary">{dkimResult.summary}</p>
                  </div>
                  <button
                    type="button"
                    className="qf-pill-btn"
                    onClick={() => void handleCopy('dkim-md', dkimResult.markdownProof)}
                  >
                    {copiedId === 'dkim-md' ? <Check size={12} /> : <Copy size={12} />}
                    <span>{copiedId === 'dkim-md' ? 'Copied PR proof' : 'Copy PR proof'}</span>
                  </button>
                </div>

                {dkimResult.found && (
                  <div className="qf-verify-metrics">
                    <div className="qf-verify-metric">
                      <span className="qf-verify-metric-label">Observed Key</span>
                      <strong className="mono">
                        {dkimResult.record
                          ? `${dkimResult.record.keyType.toUpperCase()}-${dkimResult.record.keyBits}`
                          : 'Invalid / Revoked'}
                      </strong>
                    </div>
                    <div className="qf-verify-metric">
                      <span className="qf-verify-metric-label">TXT Chunks</span>
                      <strong className="mono">
                        {dkimResult.chunkByteLengths.length} ({dkimResult.chunkByteLengths.join(' + ')} B)
                      </strong>
                    </div>
                    <div className="qf-verify-metric">
                      <span className="qf-verify-metric-label">Live Key SHA-256</span>
                      <strong className="mono" title={dkimResult.liveKeySha256}>
                        {dkimResult.liveKeySha256 ? `${dkimResult.liveKeySha256.slice(0, 16)}…` : '—'}
                      </strong>
                    </div>
                    <div className="qf-verify-metric">
                      <span className="qf-verify-metric-label">DNS Wire Size</span>
                      <strong className="mono">
                        {dkimResult.estimatedDnsResponseBytes
                          ? `~${dkimResult.estimatedDnsResponseBytes} / 1,232 B`
                          : '—'}
                      </strong>
                    </div>
                  </div>
                )}

                <ChecksList checks={dkimResult.checks} />

                <div className="qf-verify-cli-tip mono">
                  <Terminal size={13} />
                  <span>
                    CLI equivalent:{' '}
                    <code>
                      npx quantafeed-pqc-scan verify dkim {dkimResult.domain} --selector{' '}
                      {dkimResult.selector}
                    </code>
                  </span>
                </div>
              </div>
            )}
          </form>
        </section>
      )}

      {/* ================================================================= */}
      {/* TAB 3: JWKS ZERO-LOGOUT DUAL-KEY ROLLOVER VERIFIER                */}
      {/* ================================================================= */}
      {activeTab === 'jwks' && (
        <section className="qf-verify-panel" aria-label="JWKS zero-logout dual-key rollover verifier">
          <form className="qf-verify-form" onSubmit={(e) => void runJwksVerify(e, false)}>
            <div className="qf-verify-fields">
              <label className="qf-field" style={{ gridColumn: '1 / -1' }}>
                <span className="qf-field-label">Domain or direct HTTPS JWKS URL (Required)</span>
                <input
                  type="text"
                  className="qf-input mono"
                  placeholder="auth.acme.com  or  https://auth.acme.com/.well-known/jwks.json"
                  value={jwksTarget}
                  onChange={(e) => setJwksTarget(e.target.value)}
                />
              </label>
              <label className="qf-field">
                <span className="qf-field-label">Expected Old `kid` (Optional)</span>
                <input
                  type="text"
                  className="qf-input mono"
                  placeholder="auth-2025-es256"
                  value={oldKid}
                  onChange={(e) => setOldKid(e.target.value)}
                />
              </label>
              <label className="qf-field">
                <span className="qf-field-label">Expected New `kid` (Optional)</span>
                <input
                  type="text"
                  className="qf-input mono"
                  placeholder="auth-2026-es384"
                  value={newKid}
                  onChange={(e) => setNewKid(e.target.value)}
                />
              </label>
            </div>
            <div className="qf-verify-form-actions">
              <button type="submit" className="qf-primary-btn" disabled={jwksLoading}>
                {jwksLoading ? 'Checking live JWKS…' : 'Verify JWKS Rollover'}
              </button>
              <button
                type="button"
                className="qf-pill-btn"
                disabled={jwksLoading}
                onClick={() => void runJwksVerify(undefined, true)}
              >
                <Sparkles size={12} />
                <span>Try sample (ES256 → ES384 overlap)</span>
              </button>
            </div>
          </form>

          {jwksError && <div className="qf-verify-error">{jwksError}</div>}

          {jwksResult && (
            <div className="qf-verify-result">
              <div className="qf-verify-result-head">
                <div>
                  <div className="qf-verify-result-title-row">
                    <h2 className="qf-verify-result-title mono">
                      {jwksResult.jwksUri ?? jwksResult.target}
                    </h2>
                    <StatusPill status={jwksResult.status} />
                  </div>
                  <p className="qf-verify-result-summary">{jwksResult.summary}</p>
                </div>
                <button
                  type="button"
                  className="qf-pill-btn"
                  onClick={() => void handleCopy('jwks-md', jwksResult.markdownProof)}
                >
                  {copiedId === 'jwks-md' ? <Check size={12} /> : <Copy size={12} />}
                  <span>{copiedId === 'jwks-md' ? 'Copied PR proof' : 'Copy PR proof'}</span>
                </button>
              </div>

              {jwksResult.keys.length > 0 && (
                <div className="qf-jwks-keys-table-wrap">
                  <table className="qf-simple-table mono">
                    <thead>
                      <tr>
                        <th>kid</th>
                        <th>Key Type</th>
                        <th>Algorithm</th>
                        <th>Bits</th>
                        <th>Use</th>
                        <th>Posture</th>
                      </tr>
                    </thead>
                    <tbody>
                      {jwksResult.keys.map((k, idx) => (
                        <tr key={`${k.kid ?? 'k'}-${idx}`}>
                          <td>{k.kid ?? '—'}</td>
                          <td>{k.kty}</td>
                          <td>{k.alg ?? '—'}</td>
                          <td>{k.keyBits ?? '—'}</td>
                          <td>{k.use}</td>
                          <td>{k.verdict}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <ChecksList checks={jwksResult.checks} />

              <div className="qf-verify-cli-tip mono">
                <Terminal size={13} />
                <span>
                  CLI equivalent:{' '}
                  <code>
                    npx quantafeed-pqc-scan verify jwks {jwksResult.target}
                    {jwksResult.expectedOldKid ? ` --old-kid ${jwksResult.expectedOldKid}` : ''}
                    {jwksResult.expectedNewKid ? ` --new-kid ${jwksResult.expectedNewKid}` : ''}
                  </code>
                </span>
              </div>
            </div>
          )}
        </section>
      )}

      {onNavigatePath && (
        <footer className="qf-verify-footer">
          <span>Want to check hard protocol limits first?</span>
          <button
            type="button"
            className="qf-link-btn"
            onClick={() => onNavigatePath('/guides/pqc-size-limits-what-breaks')}
          >
            Read the PQC Size Limits &amp; Breakage Guide →
          </button>
        </footer>
      )}
    </div>
  );
}
