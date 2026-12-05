import { useMemo, useState } from 'react';
import { ArrowRight, Check, Copy, ShieldCheck, Terminal, Wrench } from 'lucide-react';
import { inspectPastedCrypto, type PasteInspectionResult } from '@quantafeed/core/browser';
import { copyToClipboard } from '../lib/exporters';
import {
  WEB_FIX_PAGES_BY_SLUG,
  WEB_TOOL_PAGES,
  type WebToolPage,
} from '../lib/seo-pages';
import { PasteResultView } from './PasteResultView';
import type { ScanTab } from './Sidebar';

interface ToolLandingViewProps {
  tool: WebToolPage;
  busy: boolean;
  onScanDomain: (domain: string, initialTab?: ScanTab) => void;
  onScanGithubUser: (username: string) => void;
  onNavigatePath: (path: string) => void;
}

export function ToolLandingView({
  tool,
  busy,
  onScanDomain,
  onScanGithubUser,
  onNavigatePath,
}: ToolLandingViewProps) {
  const [domainInput, setDomainInput] = useState('');
  const [pasteInput, setPasteInput] = useState('');
  const [pasteResult, setPasteResult] = useState<PasteInspectionResult | null>(null);
  const [ghInput, setGhInput] = useState('');
  const [cliCopied, setCliCopied] = useState(false);

  // Interactive MTA-STS policy generator state (EasyDMARC / MXToolbox checker+generator pattern)
  const [mtaDomain, setMtaDomain] = useState('example.com');
  const [mtaMode, setMtaMode] = useState<'testing' | 'enforce'>('enforce');
  const [mtaMx, setMtaMx] = useState('*.mail.protection.outlook.com\naspmx.l.google.com');
  const [mtaMaxAge, setMtaMaxAge] = useState('604800');
  const [mtaCopied, setMtaCopied] = useState(false);

  // Interactive CycloneDX 1.6 CBOM CLI builder state
  const [cbomTarget, setCbomTarget] = useState<'local' | 'domain'>('local');
  const [cbomDomain, setCbomDomain] = useState('example.com');
  const [cbomCiGate, setCbomCiGate] = useState(true);
  const [cbomFailOn, setCbomFailOn] = useState<'exposed' | 'interim'>('exposed');

  const generatedMtaPolicy = useMemo(() => {
    const mxLines = mtaMx
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((mx) => `mx: ${mx}`);
    return [
      'version: STSv1',
      `mode: ${mtaMode}`,
      ...(mxLines.length > 0 ? mxLines : ['mx: mail.example.com']),
      `max_age: ${mtaMaxAge || '604800'}`,
    ].join('\n');
  }, [mtaMode, mtaMx, mtaMaxAge]);

  const generatedMtaDns = useMemo(() => {
    const clean = mtaDomain.trim().replace(/^https?:\/\//i, '').split('/')[0] || 'example.com';
    return `_mta-sts.${clean}. 300 IN TXT "v=STSv1; id=20261204T010000"\n_smtp._tls.${clean}. 300 IN TXT "v=TLSRPTv1; rua=mailto:tls-reports@${clean}"`;
  }, [mtaDomain]);

  const generatedCbomCmd = useMemo(() => {
    const base =
      cbomTarget === 'domain'
        ? `npx quantafeed-pqc-scan domain ${cbomDomain.trim() || 'example.com'}`
        : 'npx quantafeed-pqc-scan';
    const ciFlags = cbomCiGate ? ` --ci --fail-on ${cbomFailOn}` : '';
    return `${base}${ciFlags} --cbom --out cbom.json`;
  }, [cbomTarget, cbomDomain, cbomCiGate, cbomFailOn]);

  const handleDomainSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = domainInput.trim();
    if (!cleaned) return;
    onScanDomain(cleaned, tool.targetScanTab ?? 'overview');
  };

  const handlePasteInspect = (raw?: string) => {
    const val = (raw ?? pasteInput).trim();
    if (!val) return;
    setPasteInput(val);
    setPasteResult(inspectPastedCrypto(val));
  };

  const handleCopyCli = async (cmd: string) => {
    if (await copyToClipboard(cmd)) {
      setCliCopied(true);
      window.setTimeout(() => setCliCopied(false), 1600);
    }
  };

  const relatedFixes = tool.relatedFixSlugs
    .map((slug) => WEB_FIX_PAGES_BY_SLUG.get(slug))
    .filter((f): f is NonNullable<typeof f> => Boolean(f));

  return (
    <div className="area-page-stack seo-landing-stack">
      {/* Header */}
      <div className="page-header-row">
        <div>
          <div className="seo-eyebrow mono">
            <ShieldCheck size={13} strokeWidth={1.8} />
            <span>FREE SECURITY TOOL · ZERO SIGNUP · OPEN SOURCE</span>
          </div>
          <h1 className="page-h1">{tool.h1}</h1>
          <p className="page-sub">{tool.lead}</p>
        </div>
      </div>

      {/* Primary Interactive Tool Card */}
      {(tool.mode === 'domain' || tool.mode === 'mta_sts') && (
        <section className="qf-card-panel seo-interactive-card" aria-label={`Run ${tool.name}`}>
          <form className="seo-inline-form" onSubmit={handleDomainSubmit}>
            <input
              type="text"
              className="seo-text-input mono"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="Enter any domain (e.g. stripe.com, github.com, cloudflare.com)"
              aria-label="Domain to scan"
            />
            <button type="submit" className="btn btn-primary" disabled={busy || !domainInput.trim()}>
              <span>{busy ? 'Scanning…' : 'Run Free Check'}</span>
              <ArrowRight size={14} strokeWidth={2} />
            </button>
          </form>
          <div className="seo-sample-chips">
            <span className="seo-chip-lbl">Try live:</span>
            {['google.com', 'cloudflare.com', 'stripe.com', 'github.com', 'okta.com'].map((ex) => (
              <button
                key={ex}
                type="button"
                className="qf-pill-btn sm mono"
                onClick={() => onScanDomain(ex, tool.targetScanTab ?? 'overview')}
              >
                {ex}
              </button>
            ))}
          </div>
        </section>
      )}

      {(tool.mode === 'paste' || tool.mode === 'ssh') && (
        <section className="qf-card-panel seo-interactive-card" aria-label="100% Local Crypto Paste Inspector">
          <div className="seo-card-header-row">
            <strong>100% Local In-Browser Inspector (Private Key Shield active — zero upload)</strong>
            {tool.pasteSample && (
              <button
                type="button"
                className="qf-pill-btn sm"
                onClick={() => handlePasteInspect(tool.pasteSample)}
              >
                {tool.pasteSampleLabel ?? 'Load sample'}
              </button>
            )}
          </div>
          <textarea
            className="seo-textarea mono"
            rows={5}
            value={pasteInput}
            onChange={(e) => setPasteInput(e.target.value)}
            placeholder={tool.pastePlaceholder ?? 'Paste public key, JWT, PEM certificate, or WireGuard config…'}
          />
          <div className="seo-form-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={!pasteInput.trim()}
              onClick={() => handlePasteInspect()}
            >
              <span>Inspect Locally</span>
              <ArrowRight size={14} strokeWidth={2} />
            </button>
            {pasteInput && (
              <button
                type="button"
                className="qf-pill-btn sm"
                onClick={() => {
                  setPasteInput('');
                  setPasteResult(null);
                }}
              >
                Clear
              </button>
            )}
          </div>
          {pasteResult && (
            <div style={{ marginTop: 18 }}>
              <PasteResultView result={pasteResult} />
            </div>
          )}

          {tool.mode === 'ssh' && (
            <div className="seo-divider-block">
              <strong>Or audit any GitHub user’s published SSH keys (`github.com/&lt;user&gt;.keys`)</strong>
              <form
                className="seo-inline-form"
                style={{ marginTop: 10 }}
                onSubmit={(e) => {
                  e.preventDefault();
                  const u = ghInput.trim().replace(/^@/, '');
                  if (u) onScanGithubUser(u);
                }}
              >
                <input
                  type="text"
                  className="seo-text-input mono"
                  value={ghInput}
                  onChange={(e) => setGhInput(e.target.value)}
                  placeholder="@torvalds or any GitHub username"
                />
                <button type="submit" className="btn btn-primary" disabled={busy || !ghInput.trim()}>
                  Audit GitHub Keys
                </button>
              </form>
            </div>
          )}
        </section>
      )}

      {/* Interactive MTA-STS Policy Generator */}
      {tool.mode === 'mta_sts' && (
        <section className="qf-card-panel seo-interactive-card" aria-label="MTA-STS Policy Generator">
          <div className="seo-card-header-row">
            <strong>1-Click MTA-STS Policy &amp; DNS TXT Record Generator</strong>
            <button
              type="button"
              className="qf-pill-btn sm"
              onClick={async () => {
                if (await copyToClipboard(`${generatedMtaPolicy}\n\n# DNS TXT Records:\n${generatedMtaDns}`)) {
                  setMtaCopied(true);
                  window.setTimeout(() => setMtaCopied(false), 1600);
                }
              }}
            >
              {mtaCopied ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.7} />}
              <span>{mtaCopied ? 'Copied Policy + DNS' : 'Copy Policy + DNS'}</span>
            </button>
          </div>
          <div className="seo-gen-grid">
            <label className="seo-field">
              <span>Domain</span>
              <input
                type="text"
                className="seo-text-input mono"
                value={mtaDomain}
                onChange={(e) => setMtaDomain(e.target.value)}
              />
            </label>
            <label className="seo-field">
              <span>Policy Mode</span>
              <select
                className="seo-text-input mono"
                value={mtaMode}
                onChange={(e) => setMtaMode(e.target.value === 'testing' ? 'testing' : 'enforce')}
              >
                <option value="enforce">enforce (recommended)</option>
                <option value="testing">testing (rollout phase)</option>
              </select>
            </label>
            <label className="seo-field">
              <span>max_age (seconds)</span>
              <input
                type="text"
                className="seo-text-input mono"
                value={mtaMaxAge}
                onChange={(e) => setMtaMaxAge(e.target.value)}
              />
            </label>
          </div>
          <label className="seo-field" style={{ marginTop: 10 }}>
            <span>MX Host Patterns (one per line)</span>
            <textarea
              className="seo-textarea mono"
              rows={2}
              value={mtaMx}
              onChange={(e) => setMtaMx(e.target.value)}
            />
          </label>
          <div className="seo-code-grid">
            <div>
              <div className="seo-code-label mono">/.well-known/mta-sts.txt</div>
              <pre className="seo-code-block mono">
                <code>{generatedMtaPolicy}</code>
              </pre>
            </div>
            <div>
              <div className="seo-code-label mono">DNS TXT Records</div>
              <pre className="seo-code-block mono">
                <code>{generatedMtaDns}</code>
              </pre>
            </div>
          </div>
        </section>
      )}

      {/* Interactive CycloneDX 1.6 CBOM CLI Command Builder */}
      {tool.mode === 'cbom' && (
        <section className="qf-card-panel seo-interactive-card" aria-label="CycloneDX 1.6 CBOM CLI Builder">
          <div className="seo-card-header-row">
            <strong>Interactive CycloneDX 1.6 CBOM Command Builder</strong>
            <button
              type="button"
              className="qf-pill-btn sm"
              onClick={() => void handleCopyCli(generatedCbomCmd)}
            >
              {cliCopied ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.7} />}
              <span>{cliCopied ? 'Copied' : 'Copy Command'}</span>
            </button>
          </div>
          <div className="seo-gen-grid">
            <label className="seo-field">
              <span>Scan Target</span>
              <select
                className="seo-text-input mono"
                value={cbomTarget}
                onChange={(e) => setCbomTarget(e.target.value === 'domain' ? 'domain' : 'local')}
              >
                <option value="local">Local Repo + ~/.ssh + Toolchains</option>
                <option value="domain">Live Domain Surface (TLS + Subdomains + DNS)</option>
              </select>
            </label>
            {cbomTarget === 'domain' && (
              <label className="seo-field">
                <span>Domain</span>
                <input
                  type="text"
                  className="seo-text-input mono"
                  value={cbomDomain}
                  onChange={(e) => setCbomDomain(e.target.value)}
                />
              </label>
            )}
            <label className="seo-field">
              <span>CI Fail Threshold</span>
              <select
                className="seo-text-input mono"
                value={cbomCiGate ? cbomFailOn : 'off'}
                onChange={(e) => {
                  if (e.target.value === 'off') setCbomCiGate(false);
                  else {
                    setCbomCiGate(true);
                    setCbomFailOn(e.target.value === 'interim' ? 'interim' : 'exposed');
                  }
                }}
              >
                <option value="exposed">--ci --fail-on exposed (exit 2)</option>
                <option value="interim">--ci --fail-on interim (strict PQC)</option>
                <option value="off">Report only (no CI gate)</option>
              </select>
            </label>
          </div>
          <pre className="seo-code-block mono" style={{ marginTop: 12 }}>
            <code>$ {generatedCbomCmd}</code>
          </pre>
        </section>
      )}

      {/* CLI One-Liner Strip */}
      {tool.mode !== 'cbom' && (
        <div className="home-cli-strip">
          <div className="home-cli-left">
            <Terminal size={13} strokeWidth={1.7} aria-hidden="true" />
            <span>Run from CI/CD or your terminal (zero install, zero telemetry):</span>
          </div>
          <button
            type="button"
            className="home-cli-cmd mono"
            onClick={() => void handleCopyCli(tool.cliExample)}
          >
            <span>$ {tool.cliExample}</span>
            {cliCopied ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.6} />}
          </button>
        </div>
      )}

      {/* What it checks + Related Fixes */}
      <div className="seo-two-col">
        <section className="qf-card-panel">
          <h2 className="seo-section-h2">What this check verifies</h2>
          <ul className="seo-bullet-list">
            {tool.whatItChecks.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </section>

        <section className="qf-card-panel">
          <h2 className="seo-section-h2">
            <Wrench size={14} strokeWidth={1.8} />
            <span>Copy-paste fix guides</span>
          </h2>
          <div className="seo-link-stack">
            {relatedFixes.map((fix) => (
              <a
                key={fix.slug}
                href={fix.path}
                className="seo-card-link"
                onClick={(e) => {
                  e.preventDefault();
                  onNavigatePath(fix.path);
                }}
              >
                <span className="seo-card-link-title">{fix.h1}</span>
                <span className="seo-card-link-meta mono">{fix.stack}</span>
              </a>
            ))}
          </div>
        </section>
      </div>

      {/* FAQs */}
      {tool.faqs.length > 0 && (
        <section className="qf-card-panel" aria-label="Frequently asked questions">
          <h2 className="seo-section-h2">Frequently asked questions</h2>
          <dl className="seo-faq-list">
            {tool.faqs.map((faq) => (
              <div key={faq.q} className="seo-faq-item">
                <dt>{faq.q}</dt>
                <dd>{faq.a}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      {/* Sibling Tools Hub (MXToolbox / EasyDMARC internal linking pattern) */}
      <section className="qf-card-panel" aria-label="All free QuantaFeed security tools">
        <h2 className="seo-section-h2">More free QuantaFeed security tools</h2>
        <div className="seo-pill-cloud">
          {WEB_TOOL_PAGES.map((t) => (
            <a
              key={t.slug}
              href={t.path}
              className={`qf-pill-btn sm${t.slug === tool.slug ? ' active' : ''}`}
              onClick={(e) => {
                e.preventDefault();
                onNavigatePath(t.path);
              }}
            >
              {t.shortName}
            </a>
          ))}
        </div>
      </section>
    </div>
  );
}
