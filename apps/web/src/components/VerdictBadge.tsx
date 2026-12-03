import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { PqcVerdict, ThreatClock } from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { CLOCK_LABELS, SIMPLE_CLOCK_LABELS, VERDICT_META } from '../lib/verdict';
import { copyToClipboard } from '../lib/exporters';

export function VerdictBadge({
  verdict,
  size = 'sm',
  showPlain = false,
}: {
  verdict: PqcVerdict;
  size?: 'sm' | 'lg';
  showPlain?: boolean;
}) {
  const { isSimple } = useAudience();
  const meta = VERDICT_META[verdict] ?? VERDICT_META.INCONCLUSIVE;
  const text = isSimple ? meta.simpleShort : showPlain ? meta.label : meta.short;
  return (
    <span
      className={`verdict-badge verdict-${verdict}${size === 'lg' ? ' lg' : ''}`}
      title={isSimple ? meta.simpleExplain : meta.plain}
    >
      <span className="verdict-dot" aria-hidden="true" />
      {text}
    </span>
  );
}

export function ClockBadge({ clock }: { clock: ThreatClock }) {
  const { isSimple } = useAudience();
  const label = isSimple ? SIMPLE_CLOCK_LABELS[clock] : CLOCK_LABELS[clock];
  return <span className={`clock-pill clock-${clock}`}>{label ?? clock}</span>;
}

export function CopyButton({
  text,
  label = 'Copy',
  copiedLabel = 'Copied',
  className = 'btn btn-xs',
}: {
  text: string;
  label?: string;
  copiedLabel?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleClick = async () => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <button type="button" className={className} onClick={handleClick}>
      {copied ? <Check size={13} strokeWidth={1.8} /> : <Copy size={13} strokeWidth={1.6} />}
      <span>{copied ? copiedLabel : label}</span>
    </button>
  );
}
