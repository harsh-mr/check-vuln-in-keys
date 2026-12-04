import {
  ArrowRight,
  Award,
  Calendar,
  ChevronRight,
  Columns2,
  ExternalLink,
  Eye,
  FileText,
  Globe,
  KeyRound,
  Lock,
  LockOpen,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  Zap,
} from 'lucide-react';
import { useAudience } from '../lib/audience';
import { TOP_BENCHMARKS } from '../lib/verdict';

interface NsaAdvisoryGuideProps {
  daysRemaining: number;
  onScanExample: (domain: string) => void;
  onCompareDomains: (domainA: string, domainB: string) => void;
  onOpenDemo: () => void;
  /**
   * 'home': the top-sites benchmark plus a short "why now" teaser.
   * 'guide': the full advisory explainer (cheat sheet, six steps, deadlines, sources).
   */
  variant?: 'home' | 'guide';
  onOpenGuide?: () => void;
}

const SIX_ACTIONS = [
  {
    num: '01',
    simpleTitle: 'Find everywhere encryption is used',
    techTitle: 'Inventory where cryptography is used',
    simpleBody:
      'List all public websites, login pages, remote access tools, email servers, certificates, and software signing tools — especially systems holding sensitive long-term data.',
    techBody:
      'Enumerate internet-facing & internal TLS, IPsec, SSH, PKI/X.509, code signing, Wi-Fi, and identity credentials; flag non-CNSA 1.0/2.0 algorithms (P-256, X25519, EdDSA, DSA, weak DH, pairing crypto).',
    tag: 'Automated by QuantaFeed',
  },
  {
    num: '02',
    simpleTitle: 'Upgrade websites & app servers to quantum-safe locks',
    techTitle: 'Move TLS services to TLS 1.3 with approved profiles',
    simpleBody:
      'Turn on modern hybrid quantum encryption on load balancers and web servers — this delivers the biggest immediate protection without redesigning your app.',
    techBody:
      'Enable TLS 1.3 with PQC or IETF RFC 10024 hybrid key exchange (X25519MLKEM768 / SecP384r1MLKEM1024), remove weak curves and deprecated DH groups (IKE 22–24), and phase out TLS 1.2.',
    tag: 'Checked Live',
  },
  {
    num: '03',
    simpleTitle: 'Prepare modern certificate providers',
    techTitle: 'Stand up PQC Certificate Authorities & roots of trust',
    simpleBody:
      'Ask your cloud or certificate provider about their quantum-safe certificate plan, and ensure core trust certificates use strong modern key sizes.',
    techBody:
      'Engage PKI/CA providers on ML-DSA readiness; verify RSA-3072+ or ECDSA P-384 base sizes for roots (RSA-2048 noted as legacy-only exception).',
    tag: 'Checked in Chain',
  },
  {
    num: '04',
    simpleTitle: 'Rotate old certificates, keys & software signing',
    techTitle: 'Replace certificates, PKI & code signing',
    simpleBody:
      'Replace outdated certificates, login token signers, developer keys, and app update signatures so nothing relies on older locks.',
    techBody:
      'Audit X.509 chains, JWT ES256/EdDSA signers, SSH user/host keys, and software/firmware signing; move firmware signing to LMS/XMSS (NIST SP 800-208) and general signing toward ML-DSA-87.',
    tag: 'CLI + Repo Audit',
  },
  {
    num: '05',
    simpleTitle: 'Update core server software & turn on defaults',
    techTitle: 'Update software & firmware to enable PQC',
    simpleBody:
      'Many fixes only need a standard software version update on your servers — and remember to turn off older default settings afterward.',
    techBody:
      'Upgrade to OpenSSL >= 3.5, OpenSSH >= 10.0 (10.6 for ssh-mldsa44-ed25519), Go >= 1.24, Nginx >= 1.27.3, Caddy >= 2.10, Envoy >= 1.33; explicitly disable non-PQC defaults.',
    tag: 'npx quantafeed-pqc-scan',
  },
  {
    num: '06',
    simpleTitle: 'Isolate old gear & keep checking',
    techTitle: 'Triage non-upgradable systems & detect weak crypto',
    simpleBody:
      'For older systems that cannot upgrade today, use stronger temporary settings, limit network access, and watch for regressions.',
    techBody:
      'Document POA&M mitigations, step up to CNSA 1.0 interim algorithms (P-384 / RSA-3072+), segment legacy hosts, and monitor live traffic for residual weak algorithms.',
    tag: 'Continuous Check',
  },
];

const TIMELINE = [
  {
    date: 'Dec 2, 2026',
    simpleLabel: 'Governments say: start now',
    label: 'NSA PP-26-4956 & UK NCSC',
    desc: 'NSA urges immediate acceleration toward PQC alongside ONCD/CISA joint statement on frontier AI cryptanalysis disclosures.',
    active: true,
  },
  {
    date: 'Jan 1, 2027',
    simpleLabel: 'New US government purchases must be quantum-safe',
    label: 'CNSA 2.0 New Acquisitions',
    desc: 'CNSA 2.0 required in new US NSS purchases; India DST critical-infrastructure roadmap begins (2027–2029).',
    active: true,
  },
  {
    date: 'Dec 31, 2030',
    simpleLabel: 'US agencies switch key exchange',
    label: 'EO 14412 PQ Key Exchange',
    desc: 'US federal civilian systems deadline for post-quantum key exchange; NIST IR 8547 deprecates classical public-key crypto.',
    active: false,
  },
  {
    date: 'Dec 31, 2031',
    simpleLabel: 'Full switch for national security systems',
    label: 'Full CNSA 2.0 & Signatures',
    desc: 'Full CNSA 2.0 compliance mandatory for NSS; EO 14412 PQ signatures deadline; UK NCSC high-priority target (Jan 1, 2031).',
    active: false,
  },
  {
    date: '2035',
    simpleLabel: 'Old encryption no longer allowed',
    label: 'Classical Crypto Disallowed',
    desc: 'NIST IR 8547 & NSM-10 disallow quantum-vulnerable RSA, ECDH, ECDSA, and EdDSA across all key sizes.',
    active: false,
  },
];

const STEP_ICONS = [Search, Globe, Award, KeyRound, RefreshCw, Eye];

const LOCK_LADDER = [
  {
    key: 'old',
    tone: 'bad' as const,
    icon: LockOpen,
    title: 'Replace',
    note: 'Older locks flagged for upgrade',
    simpleChips: ['2000s-era website locks', 'Older login & app keys', 'Legacy remote access'],
    chips: ['P-256', 'X25519', 'Ed25519', 'RSA-2048', 'TLS 1.2'],
  },
  {
    key: 'bridge',
    tone: 'warn' as const,
    icon: Lock,
    title: 'Halfway',
    note: 'Stronger temporary step',
    simpleChips: ['Heavier classic keys', 'Short-term compliance bridge', 'Safe while planning rollout'],
    chips: ['P-384', 'RSA-3072', 'AES-256', 'SHA-384'],
  },
  {
    key: 'target',
    tone: 'good' as const,
    icon: ShieldCheck,
    title: 'Future-Proof',
    note: 'Quantum-resistant target',
    simpleChips: ['Hybrid quantum web locks', 'Zero-downtime modern protection', 'Ready for 2027–2035 rules'],
    chips: ['X25519MLKEM768', 'ML-KEM-1024', 'ML-DSA-87', 'OpenSSH 10 ML-KEM'],
  },
];

const SIMPLE_BENCH_NOTES: Record<string, string> = {
  'google.com': 'Future-proof across website & apps',
  'cloudflare.com': 'Future-proof across site & email',
  'rbi.org.in': 'Future-proof across main services',
  'stripe.com': 'Main site & app services still on older locks',
  'github.com': 'Website still on older locks',
};

function LockLadder() {
  const { isSimple } = useAudience();
  return (
    <ol className="lock-ladder" aria-label="Encryption from outdated to future-proof">
      {LOCK_LADDER.map((rung, i) => {
        const Icon = rung.icon;
        const items = isSimple ? rung.simpleChips : rung.chips;
        return (
          <li key={rung.key} className="lock-rung" data-tone={rung.tone}>
            <div className="lock-rung-head">
              <span className="lock-rung-icon" aria-hidden="true">
                <Icon size={18} strokeWidth={1.9} />
              </span>
              <span>
                <span className="lock-rung-title">{rung.title}</span>
                <span className="lock-rung-note">{rung.note}</span>
              </span>
            </div>
            <ul className="lock-chips">
              {items.map((chip) => (
                <li key={chip} className="lock-chip">
                  {chip}
                </li>
              ))}
            </ul>
            {i < LOCK_LADDER.length - 1 && (
              <ChevronRight className="lock-rung-arrow" size={20} strokeWidth={1.7} aria-hidden="true" />
            )}
          </li>
        );
      })}
    </ol>
  );
}

const OFFICIAL_SOURCES = [
  {
    simpleLabel: 'US government encryption advisory (Dec 2026 PDF)',
    label: 'NSA Advisory PP-26-4956 (Dec 2026 PDF)',
    url: 'https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF',
  },
  {
    simpleLabel: 'Modern web encryption standard (IETF)',
    label: 'IETF RFC 10024 (Hybrid TLS 1.3 ML-KEM)',
    url: 'https://datatracker.ietf.org/doc/rfc10024/',
  },
  {
    simpleLabel: '2027–2035 upgrade timeline FAQ (PDF)',
    label: 'NSA CNSA 2.0 FAQ (v2.2, Oct 2026)',
    url: 'https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF',
  },
  {
    simpleLabel: 'Questions to ask your software vendors',
    label: 'ASD / CISA / NSA Vendor PQC Questions',
    url: 'https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors',
  },
];

function gradeToneKey(grade: string): 'cnsa2' | 'hybrid' | 'interim' | 'exposed' {
  if (grade === 'A+') return 'cnsa2';
  if (grade === 'A') return 'hybrid';
  if (grade === 'B' || grade === 'C') return 'interim';
  return 'exposed';
}

export function NsaAdvisoryGuide({
  daysRemaining,
  onScanExample,
  onCompareDomains,
  onOpenDemo,
  variant = 'guide',
  onOpenGuide,
}: NsaAdvisoryGuideProps) {
  const { isSimple } = useAudience();

  if (variant === 'home') {
    return (
      <div className="home-guide">
        {/* Restrained architectural 2027 · 2030 · 2035 timeline strip */}
        <div className="home-rail-strip" aria-label="Global upgrade timeline">
          <div className="home-rail-dates mono">
            <span className="rail-stop active">2027</span>
            <span className="rail-line" aria-hidden="true" />
            <span className="rail-stop">2030</span>
            <span className="rail-line" aria-hidden="true" />
            <span className="rail-stop">2035</span>
          </div>
          <p className="home-rail-note">
            {isSimple
              ? `Nothing is broken today — the first government milestone starts Jan 1, 2027 (${daysRemaining} days away), with full transition through 2035.`
              : `${daysRemaining} days to Jan 1, 2027 CNSA 2.0 acquisitions milestone (2027–2035 transition · NSA PP-26-4956).`}
          </p>
          {onOpenGuide && (
            <button type="button" className="btn btn-xs" onClick={onOpenGuide}>
              <span>{isSimple ? 'Why now' : 'Read guide'}</span>
              <ArrowRight size={12} strokeWidth={1.8} />
            </button>
          )}
        </div>

        {renderBenchmark()}
      </div>
    );
  }

  return (
    <div className="home-guide">
      {renderGuide()}
    </div>
  );

  function renderBenchmark() {
    return (
      <section className="home-section" aria-label="How major websites score right now">
        <div className="home-section-head">
          <h2 className="home-section-title">
            {isSimple
              ? 'How major companies score right now'
              : 'Live Wire Benchmarks — Pure ML-KEM-1024 vs. Hybrid vs. Classical ECC'}
          </h2>
          <div className="home-section-actions">
            <button
              type="button"
              className="btn btn-xs"
              onClick={() => onCompareDomains('google.com', 'stripe.com')}
            >
              <Columns2 size={12} strokeWidth={1.7} />
              <span>google.com vs stripe.com</span>
            </button>
            <button
              type="button"
              className="btn btn-xs"
              onClick={() => onCompareDomains('cloudflare.com', 'github.com')}
            >
              <Columns2 size={12} strokeWidth={1.7} />
              <span>cloudflare.com vs github.com</span>
            </button>
          </div>
        </div>

        <div className="bench-table" role="list">
          {TOP_BENCHMARKS.map((site) => {
            const toneKey = gradeToneKey(site.grade);
            const peer = site.domain === 'google.com' ? 'stripe.com' : 'google.com';
            return (
              <div key={site.domain} className="bench-row" data-tone={toneKey} role="listitem">
                <div className="bench-site">
                  <span className="bench-dot" aria-hidden="true" />
                  <div className="bench-site-text">
                    <span className="bench-name">{site.label}</span>
                    <span className="bench-domain mono">{site.domain}</span>
                  </div>
                </div>

                <div className="bench-bar-cell">
                  <div className="bench-bar-track" aria-hidden="true">
                    <div
                      className="bench-bar-fill"
                      style={{ width: `${site.score}%` }}
                    />
                  </div>
                  <span className="bench-note">
                    {isSimple
                      ? SIMPLE_BENCH_NOTES[site.domain] ?? site.shortNote
                      : `${site.group} · ${site.shortNote}`}
                  </span>
                </div>

                <div className="bench-score-cell mono tabular">
                  <span className="bench-score-num">{site.score}</span>
                  <span className="bench-score-grade">{site.grade}</span>
                </div>

                <div className="bench-actions">
                  <button
                    type="button"
                    className="btn btn-xs"
                    onClick={() => onScanExample(site.domain)}
                  >
                    <span>{isSimple ? 'Test live' : 'Scan'}</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-xs btn-ghost"
                    onClick={() => onCompareDomains(site.domain, peer)}
                  >
                    <span>vs {peer === 'google.com' ? 'Google' : 'Stripe'}</span>
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    );
  }

  function renderGuide() {
    return (
      <>
      {/* 1. WHAT HAPPENED ON DEC 2, 2026 — HERO BRIEFING BANNER */}
      <section className="nsa-brief-card" aria-label="NSA December 2026 Post-Quantum Advisory Summary">
        <div className="nsa-brief-top">
          <h2 className="nsa-brief-title">
            <FileText size={17} strokeWidth={1.8} className="nsa-brief-icon" aria-hidden="true" />
            <span>
              {isSimple
                ? 'Why governments urged encryption upgrades on Dec 2, 2026'
                : 'NSA PP-26-4956: Immediate Actions Toward Post-Quantum (Dec 2, 2026)'}
            </span>
          </h2>
          <span className={`nsa-countdown-chip${isSimple ? '' : ' mono'}`}>
            <Calendar size={12} strokeWidth={1.7} />
            <span>
              {isSimple
                ? `${daysRemaining} days to Jan 1, 2027 milestone`
                : `${daysRemaining} days to Jan 1, 2027 CNSA 2.0`}
            </span>
          </span>
        </div>

        {isSimple ? (
          <ul className="why-reasons">
            <li>
              <span className="why-icon" data-tone="bad" aria-hidden="true">
                <Radio size={18} strokeWidth={1.8} />
              </span>
              <span>
                <strong>Recorded today, unlocked later.</strong> Attackers save encrypted traffic now to
                decrypt once quantum computers can.
              </span>
            </li>
            <li>
              <span className="why-icon" data-tone="warn" aria-hidden="true">
                <Zap size={18} strokeWidth={1.8} />
              </span>
              <span>
                <strong>The timeline just got shorter.</strong> New research moved US and UK
                security agencies to say &ldquo;start now&rdquo; on Dec 2, 2026.
              </span>
            </li>
            <li>
              <span className="why-icon" data-tone="good" aria-hidden="true">
                <ShieldCheck size={18} strokeWidth={1.8} />
              </span>
              <span>
                <strong>Nothing is broken today.</strong> This is a planned upgrade, starting with
                websites, apps, remote access, and vendors.
              </span>
            </li>
          </ul>
        ) : (
        <p className="nsa-brief-body">
          <>
              Published <strong>December 2, 2026</strong> alongside the ONCD/NSA/CISA joint statement on
              frontier AI cryptanalysis disclosures and UK NCSC migration guidance,{' '}
              <span className="mono">PP-26-4956</span> directs owners, operators, and vendors to
              accelerate transition to <strong>ML-KEM (FIPS 203)</strong> and{' '}
              <strong>ML-DSA (FIPS 204)</strong> — explicitly permitting{' '}
              <span className="mono">IETF RFC 10024</span> hybrid TLS 1.3 key exchange (
              <span className="mono">X25519MLKEM768</span>) for immediate HNDL mitigation while calling
              out <strong>256-bit elliptic curves</strong> (P-256, X25519, Ed25519), DSA, weak DH, and
              pairing-based curves for inventory and replacement.
          </>
        </p>
        )}

        <div className="nsa-quick-try">
          <span className="nsa-quick-label">
            {isSimple ? 'More live sites to inspect right now:' : 'Additional live empirical checks:'}
          </span>
          <div className="nsa-quick-pills">
            {[
              { domain: 'incometax.gov.in', simpleHint: 'Protected', techHint: 'India Gov · Hybrid' },
              { domain: 'uidai.gov.in', simpleHint: 'Needs upgrade', techHint: 'India Gov · Classical' },
              { domain: 'flipkart.com', simpleHint: 'Homepage gap', techHint: 'Apex vs www Gap' },
              { domain: 'www.quantafeed.com', simpleHint: 'Protected', techHint: 'Self-Check · Hybrid' },
            ].map((item) => (
              <button
                key={item.domain}
                type="button"
                className="nsa-try-btn"
                onClick={() => onScanExample(item.domain)}
              >
                <span className="mono">{item.domain}</span>
                <span className="nsa-try-hint">{isSimple ? item.simpleHint : item.techHint}</span>
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* 2. THE OFFICIAL ALGORITHM CHEAT SHEET (PP-26-4956 APPENDIX TABLES I & II) */}
      <section className="home-section" aria-label="NSA PP-26-4956 Algorithm Classification">
        <div className="home-section-head">
          <h2 className="home-section-title">
            {isSimple
              ? 'Which encryption locks are outdated vs. quantum-safe?'
              : 'Flagged Classical vs. CNSA 1.0 Interim vs. Quantum-Ready Algorithms'}
          </h2>
          {!isSimple && <span className="meta-pill">PP-26-4956 TABLES I &amp; II</span>}
        </div>

        {isSimple ? (
          <LockLadder />
        ) : (
        <div className="algo-matrix">
          {/* Column 1: Flagged / Replace */}
          <div className="algo-col algo-exposed">
            <div className="algo-col-head">
              <ShieldAlert size={15} strokeWidth={1.8} />
              <span>Flagged / Non-CNSA (PP-26-4956)</span>
            </div>
            <p className="algo-col-sub">
              Explicitly called out in PP-26-4956 Action 1 &amp; Action 2 for inventory and removal.
            </p>
            <ul className="algo-list">
              <li>
                <strong>256-bit Elliptic Curves:</strong>{' '}
                <span className="mono">P-256 (secp256r1)</span>, <span className="mono">X25519</span>,{' '}
                <span className="mono">Ed25519 / EdDSA</span>
              </li>
              <li>
                <strong>Smaller RSA &amp; Legacy DH:</strong>{' '}
                <span className="mono">RSA &lt; 3072</span> (<span className="mono">RSA-2048</span>{' '}
                legacy-only footnote), <span className="mono">DSA</span>, <span className="mono">DH &lt; 3072</span>,{' '}
                <span className="mono">IKE groups 22–24</span>
              </li>
              <li>
                <strong>Pairing-Based Crypto:</strong>{' '}
                <span className="mono">BLS12-381</span>, <span className="mono">BN254</span>
              </li>
              <li>
                <strong>Legacy Protocols &amp; Tokens:</strong>{' '}
                <span className="mono">TLS 1.2 / 1.1</span> without TLS 1.3 PQC, JWT{' '}
                <span className="mono">ES256 / EdDSA</span>, WireGuard without{' '}
                <span className="mono">PresharedKey</span>
              </li>
            </ul>
          </div>

          {/* Column 2: Interim Stopgap */}
          <div className="algo-col algo-interim">
            <div className="algo-col-head">
              <Wrench size={15} strokeWidth={1.8} />
              <span>Interim Stopgap (CNSA 1.0)</span>
            </div>
            <p className="algo-col-sub">
              CNSS Policy 15 (Oct 2016) interim floor for systems that cannot yet deploy ML-KEM / ML-DSA.
            </p>
            <ul className="algo-list">
              <li>
                <strong>Elliptic Curves (384-bit+):</strong>{' '}
                <span className="mono">ECDH / ECDSA P-384</span> (and <span className="mono">P-521</span>)
              </li>
              <li>
                <strong>Larger RSA &amp; DH:</strong>{' '}
                <span className="mono">RSA &gt;= 3072-bit</span>, <span className="mono">DH &gt;= 3072-bit</span>{' '}
                (RFC 3526)
              </li>
              <li>
                <strong>Symmetric &amp; Hashing:</strong>{' '}
                <span className="mono">AES-256</span>, <span className="mono">SHA-384</span>
              </li>
              <li>
                <strong>Interim SSH / JWT:</strong>{' '}
                OpenSSH <span className="mono">sntrup761x25519</span>, JWT <span className="mono">ES384</span>,
                DNSSEC <span className="mono">Alg 14 (P-384)</span>
              </li>
            </ul>
          </div>

          {/* Column 3: Quantum-Ready Target */}
          <div className="algo-col algo-ready">
            <div className="algo-col-head">
              <ShieldCheck size={15} strokeWidth={1.8} />
              <span>Quantum-Ready (RFC 10024 &amp; CNSA 2.0)</span>
            </div>
            <p className="algo-col-sub">
              NIST FIPS 203/204/205 &amp; IETF RFC 10024 hybrid/pure post-quantum standards.
            </p>
            <ul className="algo-list">
              <li>
                <strong>TLS 1.3 Key Exchange:</strong>{' '}
                <span className="mono">ML-KEM-1024 (0x0202)</span> (CNSA 2.0),{' '}
                <span className="mono">SecP384r1MLKEM1024 (0x11ed)</span>,{' '}
                <span className="mono">X25519MLKEM768 (0x11ec)</span> (RFC 10024 Web Hybrid)
              </li>
              <li>
                <strong>Digital Signatures:</strong>{' '}
                <span className="mono">ML-DSA-87</span> (FIPS 204 CNSA 2.0),{' '}
                <span className="mono">LMS / XMSS</span> (NIST SP 800-208 firmware signing)
              </li>
              <li>
                <strong>Symmetric &amp; Hashing:</strong>{' '}
                <span className="mono">AES-256</span> (FIPS 197), <span className="mono">SHA-384 / SHA-512</span>
              </li>
              <li>
                <strong>Modern SSH &amp; VPN:</strong>{' '}
                OpenSSH 10.0+ <span className="mono">mlkem768x25519-sha256</span>, OpenSSH 10.6{' '}
                <span className="mono">ssh-mldsa44-ed25519</span>, WireGuard + 256-bit PSK
              </li>
            </ul>
          </div>
        </div>
        )}
      </section>

      {/* 3. NSA'S 6 IMMEDIATE ACTIONS CHECKLIST */}
      <section className="home-section" aria-label="NSA Six Immediate Actions">
        <div className="home-section-head">
          <h2 className="home-section-title">
            {isSimple
              ? 'The 6 recommended upgrade steps — ordered for fastest protection'
              : 'NSA PP-26-4956: 6 Immediate Actions Ordered for Broadest Risk Reduction'}
          </h2>
          <button type="button" className="btn btn-sm" onClick={onOpenDemo}>
            <span>{isSimple ? 'See Sample Report' : 'See Full-Stack Sample Report'}</span>
            <ArrowRight size={13} strokeWidth={1.8} />
          </button>
        </div>

        {isSimple ? (
          <ol className="step-flow">
            {SIX_ACTIONS.map((a, i) => {
              const Icon = STEP_ICONS[i] ?? Search;
              return (
                <li key={a.num} className="step-flow-item" title={a.simpleBody}>
                  <span className="step-flow-icon" aria-hidden="true">
                    <Icon size={20} strokeWidth={1.8} />
                  </span>
                  <span className="step-flow-num">Step {i + 1}</span>
                  <span className="step-flow-title">{a.simpleTitle}</span>
                  <span className="sr-only">{a.simpleBody}</span>
                </li>
              );
            })}
          </ol>
        ) : (
        <div className="actions-grid">
          {SIX_ACTIONS.map((a) => (
            <article key={a.num} className="action-card">
              <div className="action-card-top">
                <span className="action-num mono">{a.num}</span>
                <span className="action-tag mono">{a.tag}</span>
              </div>
              <h3 className="action-title">{a.techTitle}</h3>
              <p className="action-body">{a.techBody}</p>
            </article>
          ))}
        </div>
        )}
      </section>

      {/* 4. OFFICIAL MIGRATION DEADLINES TIMELINE */}
      <section className="home-section" aria-label="Post-Quantum Migration Deadlines">
        <div className="home-section-head">
          <h2 className="home-section-title">
            {isSimple
              ? 'Key upgrade milestones (2026 – 2035)'
              : 'CNSA 2.0, Executive Order 14412, NIST IR 8547 & UK NCSC Timelines'}
          </h2>
        </div>

        {isSimple ? (
          <ol className="deadline-line" aria-label="Post-quantum deadlines">
            {TIMELINE.map((t, i) => (
              <li
                key={t.date}
                className={`deadline-stop${t.active ? ' due' : ''}`}
                title={t.desc}
              >
                <span className="deadline-dot" aria-hidden="true" />
                {i === 0 && <span className="deadline-today">Today</span>}
                <span className="deadline-date">{t.date}</span>
                <span className="deadline-label">{t.simpleLabel}</span>
              </li>
            ))}
          </ol>
        ) : (
        <div className="timeline-strip">
          {TIMELINE.map((t) => (
            <div key={t.date} className={`timeline-step${t.active ? ' active' : ''}`}>
              <div className="timeline-date mono">{t.date}</div>
              <div className="timeline-label">{t.label}</div>
              <p className="timeline-desc">{t.desc}</p>
            </div>
          ))}
        </div>

        )}

        {/* Official Primary Sources */}
        <div className="sources-strip">
          <span className="sources-label">Primary references</span>
          <div className="sources-links">
            {OFFICIAL_SOURCES.map((s) => (
              <a
                key={s.url}
                href={s.url}
                target="_blank"
                rel="noopener noreferrer"
                className="source-link"
              >
                <span>{isSimple ? s.simpleLabel : s.label}</span>
                <ExternalLink size={11} strokeWidth={1.7} />
              </a>
            ))}
          </div>
        </div>
      </section>
      </>
    );
  }
}
