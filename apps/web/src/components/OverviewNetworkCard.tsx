import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, Wifi } from 'lucide-react';
import { useAudience } from '../lib/audience';
import {
  detectBrowserMlkemSupport,
  NETTEST_ORDER,
  readConfiguredNettestEndpoints,
  runNetworkTests,
  submitAnonymousNettest,
  type NettestRunResult,
} from '../lib/nettest';

interface OverviewNetworkCardProps {
  onOpenNetwork?: () => void;
}

/**
 * Compact "Your network" card on the domain report overview.
 * Runs the client-side network test lazily ONLY when scrolled into view
 * (via IntersectionObserver), with a visible one-line disclosure note.
 */
export function OverviewNetworkCard({ onOpenNetwork }: OverviewNetworkCardProps) {
  const { isSimple } = useAudience();
  const cardRef = useRef<HTMLElement | null>(null);
  const startedRef = useRef(false);

  const endpoints = useMemo(() => readConfiguredNettestEndpoints(), []);
  const anyConfigured = useMemo(
    () => NETTEST_ORDER.some((id) => Boolean(endpoints[id])),
    [endpoints],
  );
  const browser = useMemo(
    () => detectBrowserMlkemSupport(typeof navigator !== 'undefined' ? navigator.userAgent : ''),
    [],
  );

  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<NettestRunResult | null>(null);

  useEffect(() => {
    if (!anyConfigured || startedRef.current) return;
    const node = cardRef.current;
    if (!node) return;

    const trigger = () => {
      if (startedRef.current) return;
      startedRef.current = true;
      setLoading(true);
      void runNetworkTests({ endpoints })
        .then(async (res) => {
          setResult(res);
          if (!res.privacyOptOut && res.anyConfigured) {
            await submitAnonymousNettest(res);
          }
        })
        .finally(() => setLoading(false));
    };

    if (typeof IntersectionObserver === 'undefined') {
      trigger();
      return;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          observer.disconnect();
          trigger();
        }
      },
      { rootMargin: '120px 0px' },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [anyConfigured, endpoints]);

  const pillClass = !anyConfigured
    ? browser.supportsMlkem === true
      ? 'is-good'
      : browser.supportsMlkem === false
        ? 'is-warn'
        : 'is-unknown'
    : result?.verdict === 'ready'
      ? 'is-good'
      : result?.verdict === 'partly'
        ? 'is-warn'
        : result?.verdict === 'not_ready'
          ? 'is-bad'
          : 'is-unknown';

  const statusText = !anyConfigured
    ? browser.supportsMlkem === true
      ? `Browser ready (${browser.family} ${browser.major})`
      : browser.supportsMlkem === false
        ? `Update ${browser.family} to ${browser.minSupportedMajor}+`
        : 'Device speed check ready'
    : loading
      ? 'Checking your network…'
      : result?.verdict === 'ready'
        ? 'Ready'
        : result?.verdict === 'partly'
          ? 'Partly ready'
          : result?.verdict === 'not_ready'
            ? 'Not ready'
            : 'Pending';

  return (
    <section
      ref={cardRef}
      className="overview-network-card no-print"
      aria-label="Your network post-quantum readiness"
    >
      <div className="overview-network-left">
        <div className="overview-network-title-row">
          <Wifi size={15} strokeWidth={1.9} style={{ color: 'var(--brand-coral)' }} aria-hidden="true" />
          <h2 className="overview-network-title">Your network</h2>
          <span className={`qf-status-pill ${pillClass}`}>{statusText}</span>
        </div>
        <p className="overview-network-note">
          {anyConfigured
            ? isSimple
              ? 'Checks whether your own Wi-Fi, VPN, and browser handle post-quantum encryption (anonymous counts only; respects GPC/DNT).'
              : 'Lazy client-side probe of X25519MLKEM768, ~16 KB cert flights, HTTP/3, and DNSSEC when scrolled into view (anonymous counts only; respects GPC/DNT).'
            : isSimple
              ? 'Live probe endpoints are not configured yet — open the network page to benchmark ML-KEM & ML-DSA speed on this device.'
              : 'VITE_NETTEST_* probe endpoints are unset; browser ML-KEM threshold checked locally. Open /network to run the device crypto speed test.'}
        </p>
      </div>
      {onOpenNetwork && (
        <button type="button" className="qf-pill-btn sm" onClick={onOpenNetwork}>
          <span>{isSimple ? 'Open network & speed test' : 'Full network test'}</span>
          <ArrowRight size={13} strokeWidth={1.9} />
        </button>
      )}
    </section>
  );
}
