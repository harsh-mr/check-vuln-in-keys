import { useState } from 'react';
import { Award, Check, Code2, Copy, ExternalLink, Link2 } from 'lucide-react';
import { copyToClipboard } from '../lib/exporters';

interface BadgeEmbedCardProps {
  domain: string;
}

export function BadgeEmbedCard({ domain }: BadgeEmbedCardProps) {
  const [copiedKind, setCopiedKind] = useState<'md' | 'html' | 'link' | null>(null);

  const normalized = domain.trim().toLowerCase();
  const origin =
    typeof window !== 'undefined' && window.location.origin
      ? window.location.origin
      : 'https://www.quantafeed.com';
  const publicOrigin = origin.includes('127.0.0.1') || origin.includes('localhost')
    ? 'https://www.quantafeed.com'
    : origin;

  const encoded = encodeURIComponent(normalized);
  const badgeUrl = `${publicOrigin}/badge/${encoded}.svg`;
  const previewSrc = `/badge/${encoded}.svg`;
  const reportUrl = `${publicOrigin}/report/${encoded}`;
  const ogPreviewHref = `/og/${encoded}.svg`;

  const markdownSnippet = `[![QuantaFeed Quantum Status](${badgeUrl})](${reportUrl})`;
  const htmlSnippet = `<a href="${reportUrl}"><img src="${badgeUrl}" alt="QuantaFeed Quantum Safety Status for ${normalized}" /></a>`;

  const handleCopy = async (kind: 'md' | 'html' | 'link', text: string) => {
    if (await copyToClipboard(text)) {
      setCopiedKind(kind);
      window.setTimeout(() => setCopiedKind(null), 1800);
    }
  };

  return (
    <section
      className="qf-card-panel badge-embed-card no-print"
      aria-label={`Embed live quantum safety badge for ${normalized}`}
    >
      <div className="badge-embed-head">
        <div className="badge-embed-title-wrap">
          <Award size={16} strokeWidth={1.8} className="badge-embed-icon" aria-hidden="true" />
          <div>
            <h3 className="badge-embed-title">Add Live Quantum Safety Badge to Your README</h3>
            <p className="badge-embed-sub">
              Auto-updates from live TLS 1.3 ML-KEM probes and links back to your public report card.
            </p>
          </div>
        </div>

        <a
          href={ogPreviewHref}
          target="_blank"
          rel="noreferrer"
          className="qf-pill-btn sm"
          title="Open 1200×630 Open Graph social share card"
        >
          <span>Social Card SVG</span>
          <ExternalLink size={11} strokeWidth={1.8} />
        </a>
      </div>

      <div className="badge-embed-preview-row">
        <img
          src={previewSrc}
          alt={`QuantaFeed Quantum Safety Badge for ${normalized}`}
          height={24}
          className="badge-embed-img"
        />
        <div className="badge-embed-actions">
          <button
            type="button"
            className="qf-pill-btn sm"
            onClick={() => void handleCopy('md', markdownSnippet)}
          >
            {copiedKind === 'md' ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.7} />}
            <span>{copiedKind === 'md' ? 'Copied Markdown' : 'Copy Markdown'}</span>
          </button>
          <button
            type="button"
            className="qf-pill-btn sm"
            onClick={() => void handleCopy('html', htmlSnippet)}
          >
            {copiedKind === 'html' ? <Check size={12} strokeWidth={2} /> : <Code2 size={12} strokeWidth={1.7} />}
            <span>{copiedKind === 'html' ? 'Copied HTML' : 'Copy HTML'}</span>
          </button>
          <button
            type="button"
            className="qf-pill-btn sm"
            onClick={() => void handleCopy('link', reportUrl)}
          >
            {copiedKind === 'link' ? <Check size={12} strokeWidth={2} /> : <Link2 size={12} strokeWidth={1.7} />}
            <span>{copiedKind === 'link' ? 'Copied Link' : 'Copy Report URL'}</span>
          </button>
        </div>
      </div>

      <pre className="badge-embed-code mono">
        <code>{markdownSnippet}</code>
      </pre>
    </section>
  );
}
