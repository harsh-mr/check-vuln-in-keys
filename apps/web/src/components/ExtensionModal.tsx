import { useEffect, useRef, useState } from 'react';
import { Award, Bookmark, Download, ExternalLink, Puzzle, ShieldCheck, X } from 'lucide-react';
import { buildBadgeHtml, buildBadgeMarkdown } from '../lib/exporters';
import { CopyButton } from './VerdictBadge';

interface ExtensionModalProps {
  open: boolean;
  defaultDomain?: string;
  onClose: () => void;
}

export function ExtensionModal({ open, defaultDomain, onClose }: ExtensionModalProps) {
  const [badgeDomain, setBadgeDomain] = useState(defaultDomain || 'acme.example');
  const bookmarkletRef = useRef<HTMLAnchorElement | null>(null);

  useEffect(() => {
    if (defaultDomain) setBadgeDomain(defaultDomain);
  }, [defaultDomain]);

  const origin =
    typeof window !== 'undefined' ? window.location.origin : 'https://www.quantafeed.com';
  const bookmarkletHref = `javascript:(function(){window.open('${origin}/?domain='+encodeURIComponent(location.hostname),'_blank','noopener');})();`;

  // Assign javascript: URL via DOM ref to avoid React's unsafe URL warning while providing a real draggable bookmarklet.
  useEffect(() => {
    if (open && bookmarkletRef.current) {
      bookmarkletRef.current.setAttribute('href', bookmarkletHref);
    }
  }, [open, bookmarkletHref]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const cleanDomain = badgeDomain.trim() || 'acme.example';
  const badgeMd = buildBadgeMarkdown(cleanDomain, origin);
  const badgeHtml = buildBadgeHtml(cleanDomain, origin);

  return (
    <div
      className="modal-backdrop no-print"
      role="dialog"
      aria-modal="true"
      aria-label="Browser Extension, Bookmarklet, and Live SVG Badge"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-sheet">
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Puzzle size={16} strokeWidth={1.7} />
            <h2 style={{ fontSize: 16 }}>Browser Extension, Bookmarklet &amp; Trust Badge</h2>
          </div>
          <button type="button" className="btn btn-xs btn-ghost" onClick={onClose} aria-label="Close modal">
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {/* 1. Zero-Install Draggable Bookmarklet */}
          <section className="modal-section">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 600 }}>
                <Bookmark size={14} strokeWidth={1.7} />
                <span>1. Zero-Install Bookmarklet (Any Browser)</span>
              </div>
              <span className="meta-pill">DRAG TO BOOKMARKS BAR</span>
            </div>
            <p style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
              Drag the button below onto your browser bookmarks bar. Click it on any website to open
              a live full-company PQC &amp; CDN Illusion audit immediately.
            </p>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 10 }}>
              <a
                ref={bookmarkletRef}
                href="#bookmarklet"
                className="bookmarklet-link"
                onClick={(e) => e.preventDefault()}
                title="Drag this link to your bookmarks bar"
              >
                <ShieldCheck size={14} strokeWidth={1.8} />
                <span>Check Quantum Safety</span>
              </a>
              <CopyButton text={bookmarkletHref} label="Copy Bookmarklet Code" className="btn btn-xs" />
            </div>
          </section>

          {/* 2. Chrome / Brave / Arc / Edge MV3 Extension */}
          <section className="modal-section">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 600 }}>
                <Puzzle size={14} strokeWidth={1.7} />
                <span>2. Chrome / Brave / Arc / Edge Extension (Manifest V3)</span>
              </div>
              <span className="meta-pill">CHECK-ON-CLICK DEFAULT</span>
            </div>
            <p style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
              Click the toolbar icon on any tab to inspect its TLS 1.3 ML-KEM handshake and X-Ray{' '}
              <strong>every background third-party server</strong> the page talks to (hostnames
              only — never URLs, paths, or cookies). Zero background network calls unless you enable{' '}
              <em>Auto-check while browsing</em> in Settings.
            </p>

            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
              <a
                href="/quantafeed-extension.zip"
                download="quantafeed-extension.zip"
                className="btn btn-primary btn-sm"
                style={{ textDecoration: 'none' }}
              >
                <Download size={13} strokeWidth={1.8} />
                <span>Download Extension (.zip)</span>
              </a>
              <a
                href="https://github.com/harsh-mr/check-vuln-in-keys/tree/main/packages/extension"
                target="_blank"
                rel="noreferrer"
                className="btn btn-xs"
                style={{ textDecoration: 'none' }}
              >
                <span>View Source</span>
                <ExternalLink size={11} strokeWidth={1.7} />
              </a>
            </div>

            {/* Visual Preview of Toolbar Badges */}
            <div className="ext-preview-bar">
              {[
                { badge: 'PQ+', bg: '#0B6B46', label: 'CNSA 2.0 Ready' },
                { badge: 'PQ', bg: '#0E6E78', label: 'RFC 10024 Hybrid' },
                { badge: '384', bg: '#9A5B00', label: 'CNSA 1.0 Interim' },
                { badge: '256', bg: '#B42318', label: 'PP-26-4956 Exposed' },
              ].map((b) => (
                <div key={b.badge} className="ext-badge-sample">
                  <span className="ext-icon-mock">
                    qf
                    <span className="ext-icon-pill" style={{ background: b.bg }}>
                      {b.badge}
                    </span>
                  </span>
                  <span style={{ fontSize: 11.5 }}>{b.label}</span>
                </div>
              ))}
            </div>

            {/* 3-Step Unpacked Load Guide */}
            <ol
              style={{
                margin: 0,
                paddingLeft: 18,
                fontSize: 12.5,
                color: 'var(--ink-secondary)',
                display: 'flex',
                flexDirection: 'column',
                gap: 5,
              }}
            >
              <li>
                Click <strong>Download Extension (.zip)</strong> above and unzip the{' '}
                <code className="mono">quantafeed-extension</code> folder.
              </li>
              <li>
                Open <code className="mono">chrome://extensions</code> (or{' '}
                <code className="mono">brave://extensions</code> /{' '}
                <code className="mono">edge://extensions</code>), enable{' '}
                <strong>Developer mode</strong>, click <strong>Load unpacked</strong>, and select
                the unzipped folder.
              </li>
              <li>
                Pin <strong>quantafeed</strong> to your toolbar and click it on any website to see
                its live lock + background servers (or click <em>Open Full Company Report →</em>).
                You can also point Settings to a local <code className="mono">npx quantafeed-pqc-scan --ui</code>{' '}
                scanner.
              </li>
            </ol>
          </section>

          {/* 3. Live Embeddable SVG Trust Badge */}
          <section className="modal-section">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 600 }}>
                <Award size={14} strokeWidth={1.7} />
                <span>3. Live SVG Badge for README &amp; Trust Centers</span>
              </div>
              <span className="meta-pill">GET /badge/:domain.svg</span>
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 10 }}>
              <input
                type="text"
                className="text-input mono"
                value={badgeDomain}
                onChange={(e) => setBadgeDomain(e.target.value)}
                placeholder="yourcompany.com"
                style={{ width: 220 }}
                aria-label="Domain for SVG badge"
              />
              <img
                src={`/badge/${encodeURIComponent(cleanDomain)}.svg`}
                alt={`Live quantafeed status badge for ${cleanDomain}`}
                height={22}
                style={{ display: 'block' }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div className="repro-bar" style={{ padding: '7px 10px' }}>
                <code className="repro-cmd" style={{ fontSize: 11.5 }}>
                  {badgeMd}
                </code>
                <CopyButton text={badgeMd} label="Copy Markdown" className="btn btn-xs" />
              </div>
              <div className="repro-bar" style={{ padding: '7px 10px' }}>
                <code className="repro-cmd" style={{ fontSize: 11.5 }}>
                  {badgeHtml}
                </code>
                <CopyButton text={badgeHtml} label="Copy HTML" className="btn btn-xs" />
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
