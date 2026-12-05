import { useState } from 'react';
import { ArrowRight, Check, Copy, Terminal, Wrench } from 'lucide-react';
import { copyToClipboard } from '../lib/exporters';
import { WEB_FIX_PAGES, WEB_TOOL_PAGES_BY_SLUG, type WebFixPage } from '../lib/seo-pages';

interface FixArticleViewProps {
  fix: WebFixPage;
  busy: boolean;
  onScanDomain: (domain: string) => void;
  onNavigatePath: (path: string) => void;
}

export function FixArticleView({
  fix,
  busy,
  onScanDomain,
  onNavigatePath,
}: FixArticleViewProps) {
  const [copiedCode, setCopiedCode] = useState(false);
  const [copiedVerify, setCopiedVerify] = useState(false);
  const [verifyDomain, setVerifyDomain] = useState('');

  const relatedTool = WEB_TOOL_PAGES_BY_SLUG.get(fix.relatedToolSlug);

  return (
    <div className="area-page-stack seo-landing-stack">
      <div className="page-header-row">
        <div>
          <div className="seo-eyebrow mono">
            <Wrench size={13} strokeWidth={1.8} />
            <span>FIX PLAYBOOK · {fix.stack.toUpperCase()} · LAST VERIFIED DEC 2026</span>
          </div>
          <h1 className="page-h1">{fix.h1}</h1>
          <p className="page-sub">{fix.summary}</p>
        </div>
      </div>

      {/* Symptom Callout */}
      <section className="qf-card-panel seo-symptom-card">
        <div className="seo-code-label mono">WHEN THIS FINDING TRIGGERS</div>
        <p style={{ margin: '6px 0 0' }}>{fix.symptom}</p>
      </section>

      {/* Copy-Paste Config Diff */}
      <section className="qf-card-panel">
        <div className="seo-card-header-row">
          <h2 className="seo-section-h2" style={{ margin: 0 }}>
            Copy-paste configuration fix
          </h2>
          <button
            type="button"
            className="qf-pill-btn sm"
            onClick={async () => {
              if (await copyToClipboard(fix.configSnippet)) {
                setCopiedCode(true);
                window.setTimeout(() => setCopiedCode(false), 1600);
              }
            }}
          >
            {copiedCode ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.7} />}
            <span>{copiedCode ? 'Copied Config' : 'Copy Config'}</span>
          </button>
        </div>
        <pre className="seo-code-block mono" style={{ marginTop: 12 }}>
          <code>{fix.configSnippet}</code>
        </pre>
      </section>

      {/* Live Verification Command + Inline Re-Scan */}
      <section className="qf-card-panel">
        <div className="seo-card-header-row">
          <h2 className="seo-section-h2" style={{ margin: 0 }}>
            <Terminal size={14} strokeWidth={1.8} />
            <span>Verify after deploying</span>
          </h2>
          <button
            type="button"
            className="qf-pill-btn sm"
            onClick={async () => {
              if (await copyToClipboard(fix.verifyCmd)) {
                setCopiedVerify(true);
                window.setTimeout(() => setCopiedVerify(false), 1600);
              }
            }}
          >
            {copiedVerify ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.7} />}
            <span>{copiedVerify ? 'Copied' : 'Copy Command'}</span>
          </button>
        </div>
        <pre className="seo-code-block mono" style={{ marginTop: 12 }}>
          <code>$ {fix.verifyCmd}</code>
        </pre>

        <form
          className="seo-inline-form"
          style={{ marginTop: 16 }}
          onSubmit={(e) => {
            e.preventDefault();
            if (verifyDomain.trim()) onScanDomain(verifyDomain.trim());
          }}
        >
          <input
            type="text"
            className="seo-text-input mono"
            value={verifyDomain}
            onChange={(e) => setVerifyDomain(e.target.value)}
            placeholder="Verify your live domain now (e.g. yourdomain.com)"
          />
          <button type="submit" className="btn btn-primary" disabled={busy || !verifyDomain.trim()}>
            <span>{busy ? 'Scanning…' : 'Verify Live'}</span>
            <ArrowRight size={14} strokeWidth={2} />
          </button>
        </form>

        {relatedTool && (
          <p style={{ marginTop: 12, fontSize: 13 }}>
            Or open the dedicated{' '}
            <a
              href={relatedTool.path}
              className="qf-inline-link"
              onClick={(e) => {
                e.preventDefault();
                onNavigatePath(relatedTool.path);
              }}
            >
              {relatedTool.name}
            </a>
            .
          </p>
        )}
      </section>

      {/* FAQs */}
      {fix.faqs.length > 0 && (
        <section className="qf-card-panel">
          <h2 className="seo-section-h2">FAQ</h2>
          <dl className="seo-faq-list">
            {fix.faqs.map((f) => (
              <div key={f.q} className="seo-faq-item">
                <dt>{f.q}</dt>
                <dd>{f.a}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      {/* Sibling Fix Rules */}
      <section className="qf-card-panel">
        <h2 className="seo-section-h2">All server &amp; cryptography fix guides</h2>
        <div className="seo-pill-cloud">
          {WEB_FIX_PAGES.map((item) => (
            <a
              key={item.slug}
              href={item.path}
              className={`qf-pill-btn sm${item.slug === fix.slug ? ' active' : ''}`}
              onClick={(e) => {
                e.preventDefault();
                onNavigatePath(item.path);
              }}
            >
              {item.stack}
            </a>
          ))}
        </div>
      </section>
    </div>
  );
}
