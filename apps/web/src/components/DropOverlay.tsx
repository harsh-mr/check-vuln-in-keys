import { FileUp, Lock } from 'lucide-react';

export function DropOverlay({ visible }: { visible: boolean }) {
  if (!visible) return null;
  return (
    <div className="drop-overlay no-print" aria-live="polite">
      <div className="drop-overlay-card">
        <FileUp size={32} strokeWidth={1.5} style={{ color: 'var(--accent)' }} />
        <h3 style={{ fontSize: 17 }}>Drop quantafeed-report.json to Merge Locally</h3>
        <p style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>
          Accepts <span className="mono">npx quantafeed-pqc-scan --json</span> Layer 2 machine/repo audits or
          full exposure reports.
        </p>
        <div className="meta-pill" style={{ marginTop: 4 }}>
          <Lock size={11} strokeWidth={1.7} />
          <span>Parsed 100% in your browser · Zero upload</span>
        </div>
      </div>
    </div>
  );
}
