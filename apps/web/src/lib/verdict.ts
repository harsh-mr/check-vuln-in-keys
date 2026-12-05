import type {
  CdnIllusionSummary,
  EmailDnsAudit,
  ExposureReport,
  ExposureSeverity,
  IdentityTokenAudit,
  LocalAndRepoAudit,
  PqcVerdict,
  SaasVendorFinding,
  ThreatClock,
  TlsEndpointResult,
} from '@quantafeed/core/browser';

export const CNSA2_DEADLINE_ISO = '2027-01-01T00:00:00Z';

export function getCnsa2DaysRemaining(now: Date = new Date()): number {
  const target = Date.parse(CNSA2_DEADLINE_ISO);
  const diffMs = target - now.getTime();
  return Math.max(0, Math.ceil(diffMs / 86_400_000));
}

export interface VerdictMeta {
  short: string;
  label: string;
  plain: string;
  simpleShort: string;
  simpleHeadline: string;
  simpleExplain: string;
  rank: number;
}

export const VERDICT_META: Record<PqcVerdict, VerdictMeta> = {
  CNSA_2_READY: {
    short: 'CNSA 2.0',
    label: 'CNSA 2.0 Ready',
    plain: 'Pure or CNSA 2.0 Post-Quantum',
    simpleShort: 'Future-Proof',
    simpleHeadline: 'Protected with modern future-proof locks',
    simpleExplain:
      'Traffic uses the strongest next-generation protection. Even future quantum computers cannot unlock it later.',
    rank: 0,
  },
  RFC_10024_HYBRID: {
    short: 'HYBRID PQC',
    label: 'RFC 10024 Hybrid',
    plain: 'Quantum-Hybrid Protected',
    simpleShort: 'Future-Proof',
    simpleHeadline: 'Protected against future quantum decryption',
    simpleExplain:
      'Combines today’s standard protection with future-proof locks — safe for everyday visitors and shielded against data recorded today.',
    rank: 1,
  },
  CNSA_1_INTERIM: {
    short: 'CNSA 1.0 INTERIM',
    label: 'CNSA 1.0 Interim',
    plain: 'Interim Classical (384-bit / RSA-3072+)',
    simpleShort: 'Halfway There',
    simpleHeadline: 'Stronger temporary lock — full upgrade still ahead',
    simpleExplain:
      'Uses a stronger classic lock approved as a short-term step, but should move to future-proof encryption before 2030.',
    rank: 2,
  },
  PP_26_4956_EXPOSED: {
    short: 'PP-26-4956 EXPOSED',
    label: 'PP-26-4956 Exposed',
    plain: 'Flagged Classical / 256-bit ECC',
    simpleShort: 'Needs Upgrade',
    simpleHeadline: 'Still using older locks flagged for upgrade',
    simpleExplain:
      'Your site is NOT hacked today — normal browsing still works. It just uses older protection that governments advise upgrading so recorded traffic stays private later.',
    rank: 3,
  },
  INCONCLUSIVE: {
    short: 'INCONCLUSIVE',
    label: 'Inconclusive',
    plain: 'Unverified / Blocked Probe',
    simpleShort: "Couldn't Check",
    simpleHeadline: 'Could not verify automatically',
    simpleExplain:
      'The address timed out, could not be found, or blocked our automatic check. This does not mean the site is unsafe.',
    rank: 4,
  },
};

export const CLOCK_LABELS: Record<ThreatClock, string> = {
  immediate_ecc256: 'IMMEDIATE · 256-BIT ECC',
  hndl_kex: 'HNDL · KEY EXCHANGE',
  cnsa2_2027: 'CNSA 2.0 · JAN 2027',
  pki_staged: 'WEBPKI · STAGED',
  none: 'COMPLIANT',
};

export const SIMPLE_CLOCK_LABELS: Record<ThreatClock, string> = {
  immediate_ecc256: 'PRIORITY · UPGRADE SOON',
  hndl_kex: 'PROTECT RECORDED TRAFFIC',
  cnsa2_2027: '2027 COMPLIANCE TARGET',
  pki_staged: 'WAITING ON BROWSER / CA ROLLOUT',
  none: 'UP TO DATE',
};

export const SEVERITY_LABELS: Record<ExposureSeverity, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  info: 'INFO',
  pass: 'PASS',
};

export interface PlainTakeaway {
  headline: string;
  reassurance: string;
  bullets: { tone: 'good' | 'warn' | 'info'; title: string; body: string }[];
}

export function buildPlainEnglishTakeaway(
  domain: string,
  illusion: CdnIllusionSummary,
  apex: TlsEndpointResult | undefined,
  emailDns: EmailDnsAudit | undefined,
  saasVendors: SaasVendorFinding[],
  localAudit: LocalAndRepoAudit | null,
): PlainTakeaway {
  const bullets: PlainTakeaway['bullets'] = [];
  const edgeProtected = isPqcProtected(illusion.edgeVerdict);

  if (edgeProtected) {
    bullets.push({
      tone: 'good',
      title: 'Your main website front door is protected',
      body: illusion.cdnDetected
        ? `${domain} sits behind ${illusion.cdnDetected}, which automatically locks visitor connections with modern quantum-resistant encryption.`
        : `${domain} already uses modern quantum-resistant encryption on its main website.`,
    });
  } else if (illusion.edgeVerdict === 'PP_26_4956_EXPOSED') {
    bullets.push({
      tone: 'warn',
      title: 'Your main website still uses older encryption',
      body: `${domain} uses older 256-bit encryption without a quantum-safe upgrade yet. Visitors can still browse normally, but encrypted traffic recorded today could be vulnerable later.`,
    });
  } else {
    bullets.push({
      tone: 'info',
      title: 'Main website check in progress or unverified',
      body: apex?.error
        ? `We could not complete the check on ${domain} (${apex.error}).`
        : `Checking the main connection for ${domain} now.`,
    });
  }

  if (illusion.exposedEndpoints > 0) {
    bullets.push({
      tone: 'warn',
      title: illusion.hasIllusion
        ? 'Hidden gap behind the front door ("The CDN Illusion")'
        : 'Other web addresses also need an upgrade',
      body: `${illusion.exposedEndpoints} of ${illusion.totalEndpoints} web addresses/subdomains (like api, auth, or mail) still use older encryption — even if the homepage looks green on simple checkers.`,
    });
  } else if (illusion.totalEndpoints > 0) {
    bullets.push({
      tone: 'good',
      title: `All ${illusion.pqcEndpoints} live web addresses checked are quantum-protected`,
      body: `We did not find a gap between ${domain}'s homepage and its live subdomains.`,
    });
  }

  if (illusion.exposedVendors > 0) {
    const names = saasVendors
      .filter((v) => v.verdict === 'PP_26_4956_EXPOSED')
      .slice(0, 3)
      .map((v) => v.name);
    bullets.push({
      tone: illusion.exposedEndpoints > 0 ? 'warn' : 'info',
      title: `Third-party vendor note (${illusion.exposedVendors} of ${illusion.totalVendors} apps)`,
      body: `${names.join(', ') || `${illusion.exposedVendors} connected app(s)`} detected via public DNS still use older encryption on their own servers — separate from ${domain}'s own infrastructure.`,
    });
  } else if (localAudit) {
    const issueCount = localAudit.codeFindings.filter((f) => f.category !== 'compatibility').length;
    const compatCount = localAudit.codeFindings.length - issueCount;
    bullets.push({
      tone: issueCount > 0 ? 'warn' : 'good',
      title: `Developer laptop & code scan attached (${issueCount} item${issueCount === 1 ? '' : 's'})`,
      body:
        issueCount > 0
          ? `Found ${issueCount} older encryption settings inside local configs/code${compatCount > 0 ? ` (+ ${compatCount} non-blocking upgrade compatibility note${compatCount === 1 ? '' : 's'})` : ''} and ${localAudit.sshKeys.length} SSH key record(s). Private keys were never read.`
          : 'No outdated encryption settings found in the attached local scan.',
    });
  } else if (emailDns && !emailDns.dnssec.enabled) {
    bullets.push({
      tone: 'info',
      title: 'What to do next (no panic needed)',
      body: 'This is a planned upgrade, not an active breach. Share the 1-page Print Brief with your IT/engineering team, or use "Draft Vendor Email" to ask third-party apps for their upgrade date.',
    });
  } else {
    bullets.push({
      tone: 'info',
      title: 'What to do next',
      body: 'Click "What To Fix First" for copy-paste fixes to hand your engineering team, or run `npx quantafeed-pqc-scan` on a developer machine to check private code and SSH keys.',
    });
  }

  const headline = illusion.hasIllusion
    ? `Your homepage is protected, but ${illusion.exposedEndpoints} other address(es) on ${domain} still use older encryption.`
    : isPqcProtected(illusion.surfaceVerdict)
      ? illusion.exposedVendors > 0
        ? `Good news — ${domain}'s own websites and subdomains are quantum-protected (${illusion.exposedVendors} third-party vendor note below).`
        : `Good news — ${domain} is protected against future quantum decryption across the addresses we checked.`
      : `${domain} still relies on older encryption that should be scheduled for a quantum-safe upgrade.`;

  return {
    headline,
    reassurance:
      'Plain English note: "Older Encryption" does NOT mean the website is hacked or unsafe to open today — it means traffic should be upgraded so sensitive data recorded today stays private in the future.',
    bullets,
  };
}

export function isPqcProtected(verdict: PqcVerdict): boolean {
  return verdict === 'CNSA_2_READY' || verdict === 'RFC_10024_HYBRID';
}

export function worstVerdict(verdicts: PqcVerdict[]): PqcVerdict {
  const definitive = verdicts.filter((v) => v !== 'INCONCLUSIVE');
  if (definitive.length === 0) return 'INCONCLUSIVE';
  return definitive.reduce((worst, cur) =>
    VERDICT_META[cur].rank > VERDICT_META[worst].rank ? cur : worst,
  );
}

export interface LiveScanProgress {
  domain: string;
  startedAt: string;
  streaming: boolean;
  telemetry: { message: string; ts: string }[];
  apex?: TlsEndpointResult;
  subdomains: TlsEndpointResult[];
  emailDns?: EmailDnsAudit;
  saasVendors: SaasVendorFinding[];
  identity?: IdentityTokenAudit;
  report?: ExposureReport;
  error?: string;
}

/**
 * Computes a live CDN Illusion summary from partial SSE streaming state
 * before the final `complete` report event arrives.
 */
export function deriveLiveIllusion(
  live: LiveScanProgress,
  localAudit?: LocalAndRepoAudit | null,
): CdnIllusionSummary {
  if (live.report && !localAudit) {
    return live.report.cdnIllusion;
  }

  const allEndpoints: TlsEndpointResult[] = [
    ...(live.apex ? [live.apex] : []),
    ...live.subdomains,
  ];
  const pqcEndpoints = allEndpoints.filter((e) => isPqcProtected(e.verdict)).length;
  const exposedEndpoints = allEndpoints.filter((e) => e.verdict === 'PP_26_4956_EXPOSED').length;

  const totalVendors = live.saasVendors.length;
  const pqcVendors = live.saasVendors.filter((v) => isPqcProtected(v.verdict)).length;
  const exposedVendors = live.saasVendors.filter((v) => v.verdict === 'PP_26_4956_EXPOSED').length;

  const edgeVerdict: PqcVerdict = live.apex?.verdict ?? 'INCONCLUSIVE';
  const surfaceCandidates: PqcVerdict[] = [
    ...allEndpoints.map((e) => e.verdict),
    ...(localAudit ? [localAudit.verdict] : []),
  ];
  const rawSurfaceVerdict = worstVerdict(surfaceCandidates);
  // Fail closed: an unmeasured apex can never pass on the strength of a lone subdomain.
  const surfaceVerdict: PqcVerdict =
    edgeVerdict === 'INCONCLUSIVE' && isPqcProtected(rawSurfaceVerdict)
      ? 'INCONCLUSIVE'
      : rawSurfaceVerdict;
  const hasIllusion =
    isPqcProtected(edgeVerdict) &&
    (exposedEndpoints > 0 ||
      Boolean(localAudit && localAudit.verdict === 'PP_26_4956_EXPOSED'));

  const edgeGroup = live.apex?.wire?.negotiatedGroup?.name;
  const edgeLabel = live.apex
    ? edgeGroup
      ? `${VERDICT_META[edgeVerdict].plain} (${edgeGroup})`
      : VERDICT_META[edgeVerdict].plain
    : 'Probing edge TLS 1.3…';

  const surfaceLabel =
    surfaceCandidates.length === 0
      ? 'Enumerating company surface…'
      : VERDICT_META[surfaceVerdict].plain;

  let headline = live.report?.cdnIllusion.headline ?? '';
  if (!headline || localAudit) {
    if (hasIllusion) {
      const parts: string[] = [];
      if (exposedEndpoints > 0) parts.push(`${exposedEndpoints} exposed endpoint${exposedEndpoints === 1 ? '' : 's'}`);
      if (exposedVendors > 0) parts.push(`${exposedVendors} exposed SaaS vendor${exposedVendors === 1 ? '' : 's'}`);
      if (localAudit && localAudit.verdict === 'PP_26_4956_EXPOSED') {
        const localIssues = localAudit.codeFindings.filter((f) => f.category !== 'compatibility').length;
        parts.push(`${localIssues} local/repo finding${localIssues === 1 ? '' : 's'}`);
      }
      headline = `Front door negotiates ${edgeGroup ?? 'hybrid PQC'}${live.apex?.cdnProvider ? ` via ${live.apex.cdnProvider}` : ''}, while ${parts.join(', ') || 'downstream infrastructure'} remains exposed under NSA PP-26-4956.`;
    } else if (isPqcProtected(surfaceVerdict)) {
      headline = `Full observed surface negotiates RFC 10024 / CNSA 2.0 post-quantum protection without an edge-to-origin gap.`;
    } else if (surfaceVerdict === 'PP_26_4956_EXPOSED') {
      headline = `Both edge and downstream infrastructure exhibit NSA PP-26-4956 classical 256-bit ECC or legacy exposure.`;
    } else {
      headline = `Live RFC 10024 TLS, DNSSEC, email, and SaaS stack telemetry in progress for ${live.domain}.`;
    }
  }

  return {
    hasIllusion,
    cdnDetected: live.apex?.cdnProvider,
    edgeVerdict,
    edgeLabel,
    surfaceVerdict,
    surfaceLabel,
    totalEndpoints: allEndpoints.length,
    pqcEndpoints,
    exposedEndpoints,
    totalVendors,
    pqcVendors,
    exposedVendors,
    headline,
  };
}

export interface ScoreFactor {
  label: string;
  simpleLabel: string;
  points: number;
  maxPoints: number;
  detail: string;
}

export interface QuantumScoreResult {
  /** False when the apex domain could not be verified (INCONCLUSIVE / failed probe). */
  verified: boolean;
  score: number;
  edgeScore: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  edgeGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  tone: 'cnsa2' | 'hybrid' | 'interim' | 'exposed' | 'inconclusive';
  verdictLine: string;
  simpleLine: string;
  factors: ScoreFactor[];
}

function letterFromScore(score: number): 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 92) return 'A+';
  if (score >= 82) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 35) return 'D';
  return 'F';
}

export interface BenchmarkSite {
  domain: string;
  label: string;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  group: string;
  shortNote: string;
}

/**
 * Empirically measured top reference sites (live wire handshakes via QuantaFeed)
 * used as transparent benchmark markers on the 0–100 scale and 1-click Compare peers.
 */
export const TOP_BENCHMARKS: readonly BenchmarkSite[] = [
  {
    domain: 'google.com',
    label: 'Google',
    score: 92,
    grade: 'A+',
    group: 'MLKEM1024',
    shortNote: 'Pure CNSA 2.0 across web & APIs',
  },
  {
    domain: 'cloudflare.com',
    label: 'Cloudflare',
    score: 89,
    grade: 'A',
    group: 'X25519MLKEM768',
    shortNote: 'RFC 10024 Hybrid + DNSSEC',
  },
  {
    domain: 'rbi.org.in',
    label: 'RBI (India)',
    score: 86,
    grade: 'A',
    group: 'X25519MLKEM768',
    shortNote: 'Hybrid PQC edge & services',
  },
  {
    domain: 'stripe.com',
    label: 'Stripe',
    score: 38,
    grade: 'D',
    group: 'X25519',
    shortNote: 'Classical apex & API, hybrid mail',
  },
  {
    domain: 'github.com',
    label: 'GitHub',
    score: 31,
    grade: 'F',
    group: 'X25519',
    shortNote: 'Classical 256-bit ECC',
  },
];

function verdictWeight(v: PqcVerdict): number {
  switch (v) {
    case 'CNSA_2_READY':
      return 1;
    case 'RFC_10024_HYBRID':
      return 0.925;
    case 'CNSA_1_INTERIM':
      return 0.55;
    case 'PP_26_4956_EXPOSED':
      return 0.15;
    default:
      return 0.5;
  }
}

/**
 * Transparent, deterministic 0–100 Quantum Readiness Score grounded in
 * live TLS 1.3 PQC handshakes (40), subdomain coverage (35), transport
 * hardening (15), and email/DNS + third-party vendor readiness (10).
 */
export function computeQuantumScore(
  apex: TlsEndpointResult | undefined,
  subdomains: TlsEndpointResult[],
  emailDns: EmailDnsAudit | undefined,
  saasVendors: SaasVendorFinding[],
  localAudit: LocalAndRepoAudit | null,
): QuantumScoreResult {
  // 1. Main Website Front Door (40 pts)
  const apexVerdict = apex?.verdict ?? 'INCONCLUSIVE';
  const frontDoorPts = Math.round(verdictWeight(apexVerdict) * 40);
  const edgeScore = Math.round(
    verdictWeight(apexVerdict) * 92 +
      (apex?.wire && !apex.wire.tls12Supported ? 8 : apex?.wire ? 4 : 0),
  );

  // 2. Subdomains & APIs Coverage (35 pts)
  const definitiveSubs = subdomains.filter((s) => s.verdict !== 'INCONCLUSIVE');
  let subdomainPts: number;
  let subdomainDetail: string;
  if (definitiveSubs.length > 0) {
    const avg =
      definitiveSubs.reduce((sum, s) => sum + verdictWeight(s.verdict), 0) /
      definitiveSubs.length;
    subdomainPts = Math.round(avg * 35);
    const safeSubs = definitiveSubs.filter((s) => isPqcProtected(s.verdict)).length;
    subdomainDetail = `${safeSubs}/${definitiveSubs.length} live subdomains quantum-safe`;
  } else {
    // When no additional live subdomains exist, inherit apex posture proportionally
    subdomainPts = Math.round(verdictWeight(apexVerdict) * 35);
    subdomainDetail = 'No separate exposed subdomains found';
  }

  // 3. Transport & Protocol Hardening (15 pts)
  // Note: Public WebPKI ML-DSA leaf certs are staged for 2027 browser rollout,
  // so valid TLS 1.3 + clean chain awards 12/15 and disabling TLS 1.2 awards the final +3.
  let transportPts = 0;
  let transportDetail = 'Checking TLS versions & certificates';
  if (apex?.wire) {
    const tls13Active =
      /1\.3/.test(apex.wire.negotiatedVersion) && !apex.wire.middleboxDropDetected;
    const noTls12 = !apex.wire.tls12Supported;
    const certValid = Boolean(apex.cert?.valid);
    transportPts = (tls13Active ? 9 : 3) + (noTls12 ? 3 : 0) + (certValid ? 3 : 2);
    transportDetail = !tls13Active
      ? 'TLS 1.3 not negotiated on primary handshake'
      : noTls12
        ? 'TLS 1.3 enforced (no TLS 1.2 fallback)'
        : 'TLS 1.3 active · TLS 1.2 legacy fallback allowed';
  } else if (apex) {
    transportPts = 4;
    transportDetail = apex.errorCode ? `Probe status: ${apex.errorCode}` : 'Limited telemetry';
  }

  // 4. Email, DNS & Connected Apps (10 pts: 8 Email/DNS + 2 Vendors)
  let emailPts = 3;
  let emailDetail = 'Checking DNSSEC, MTA-STS & DKIM';
  if (emailDns) {
    const dnssecPts = emailDns.dnssec.enabled ? 3 : 0;
    const mtaPts =
      emailDns.mtaSts.mode === 'enforce'
        ? 3
        : emailDns.mtaSts.mode === 'testing'
          ? 2
          : 0;
    const dkimPts =
      emailDns.dkim.length > 0 &&
      emailDns.dkim.every((k) => (k.keyBits ?? 2048) >= 2048)
        ? 2
        : 1;
    emailPts = Math.min(8, dnssecPts + mtaPts + dkimPts);
    emailDetail = `${emailDns.dnssec.enabled ? 'DNSSEC signed' : 'DNSSEC off'} · MTA-STS ${emailDns.mtaSts.mode ?? 'none'}`;
  }

  let vendorPts = 2;
  let vendorDetail = 'No lagging SaaS vendors detected';
  const defVendors = saasVendors.filter((v) => v.verdict !== 'INCONCLUSIVE');
  if (defVendors.length > 0) {
    const avgV =
      defVendors.reduce((sum, v) => sum + verdictWeight(v.verdict), 0) / defVendors.length;
    vendorPts = Math.round(avgV * 2);
    const safeV = defVendors.filter((v) => isPqcProtected(v.verdict)).length;
    vendorDetail = `${safeV}/${defVendors.length} connected apps quantum-safe`;
  }

  // Optional local audit adjustment (only when user attaches their own Layer 2 scan)
  let localPenalty = 0;
  if (localAudit && localAudit.verdict === 'PP_26_4956_EXPOSED') {
    const cryptoIssues = localAudit.codeFindings.filter((f) => f.category !== 'compatibility').length;
    localPenalty = Math.min(15, cryptoIssues * 3 + 3);
  }

  const rawTotal = frontDoorPts + subdomainPts + transportPts + emailPts + vendorPts - localPenalty;
  const score = Math.max(0, Math.min(100, rawTotal));
  const grade = letterFromScore(score);
  const edgeGrade = letterFromScore(edgeScore);

  const tone: QuantumScoreResult['tone'] = !apex
    ? 'inconclusive'
    : score >= 92
      ? 'cnsa2'
      : score >= 80
        ? 'hybrid'
        : score >= 55
          ? 'interim'
          : 'exposed';

  const simpleLine =
    score >= 92
      ? 'Excellent — top-tier quantum-safe encryption across your checked web infrastructure.'
      : score >= 80
        ? 'Strong — modern quantum-hybrid protection is active with only minor hardening items.'
        : score >= 55
          ? 'Partial — some systems are protected, while other addresses still rely on older locks.'
          : 'Upgrade needed — core web connections still use older 256-bit encryption.';

  const verdictLine =
    score >= 92
      ? 'CNSA 2.0 / Pure ML-KEM grade posture across observed infrastructure.'
      : score >= 80
        ? 'RFC 10024 Hybrid ML-KEM active; review transport & DNS hardening items.'
        : score >= 55
          ? 'Mixed edge/origin or interim posture under NSA PP-26-4956.'
          : 'Classical 256-bit ECC / legacy exposure under NSA PP-26-4956.';

  const factors: ScoreFactor[] = [
    {
      label: 'Front Door TLS',
      simpleLabel: 'Main Website Lock',
      points: frontDoorPts,
      maxPoints: 40,
      detail: apex?.wire?.negotiatedGroup?.name ?? (apex ? VERDICT_META[apexVerdict].simpleShort : 'Checking…'),
    },
    {
      label: 'Subdomains & APIs',
      simpleLabel: 'Other Web Addresses',
      points: subdomainPts,
      maxPoints: 35,
      detail: subdomainDetail,
    },
    {
      label: 'Transport Hardening',
      simpleLabel: 'Protocol & Cert Health',
      points: transportPts,
      maxPoints: 15,
      detail: transportDetail,
    },
    {
      label: 'Email, DNS & Vendors',
      simpleLabel: 'Email & Connected Apps',
      points: emailPts + vendorPts,
      maxPoints: 10,
      detail: `${emailDetail} · ${vendorDetail}`,
    },
  ];

  const verified = Boolean(apex && apex.verdict !== 'INCONCLUSIVE');

  return {
    verified,
    score,
    edgeScore,
    grade,
    edgeGrade,
    tone: verified ? tone : 'inconclusive',
    verdictLine,
    simpleLine,
    factors,
  };
}
