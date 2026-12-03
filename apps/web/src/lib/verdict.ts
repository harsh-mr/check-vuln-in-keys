import type {
  CdnIllusionSummary,
  EmailDnsAudit,
  ExposureReport,
  ExposureSeverity,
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
    simpleShort: 'Future-Proof Safe',
    simpleHeadline: 'Top-tier quantum-safe encryption active',
    simpleExplain:
      'Traffic is locked with the strongest next-generation quantum-resistant encryption. Even future quantum computers cannot decrypt it later.',
    rank: 0,
  },
  RFC_10024_HYBRID: {
    short: 'HYBRID PQC',
    label: 'RFC 10024 Hybrid',
    plain: 'Quantum-Hybrid Protected',
    simpleShort: 'Quantum Protected',
    simpleHeadline: 'Protected against future quantum decryption',
    simpleExplain:
      'Uses both traditional and modern quantum-safe locks together — safe for everyday use and shielded against "record now, decrypt later" attacks.',
    rank: 1,
  },
  CNSA_1_INTERIM: {
    short: 'CNSA 1.0 INTERIM',
    label: 'CNSA 1.0 Interim',
    plain: 'Interim Classical (384-bit / RSA-3072+)',
    simpleShort: 'Temporary Upgrade',
    simpleHeadline: 'Stronger classic lock — quantum upgrade still needed',
    simpleExplain:
      'Uses a heavier traditional lock approved as a short-term stopgap, but still needs a full quantum-safe upgrade soon.',
    rank: 2,
  },
  PP_26_4956_EXPOSED: {
    short: 'PP-26-4956 EXPOSED',
    label: 'PP-26-4956 Exposed',
    plain: 'Flagged Classical / 256-bit ECC',
    simpleShort: 'Older Encryption',
    simpleHeadline: 'Still using older encryption flagged for upgrade',
    simpleExplain:
      'This does NOT mean the site is hacked right now — normal browsing still works. It means traffic uses older math that governments now warn should be upgraded so recorded data cannot be unlocked later.',
    rank: 3,
  },
  INCONCLUSIVE: {
    short: 'INCONCLUSIVE',
    label: 'Inconclusive',
    plain: 'Unverified / Blocked Probe',
    simpleShort: "Couldn't Verify",
    simpleHeadline: 'Could not verify encryption automatically',
    simpleExplain:
      'The server timed out, could not be found, or a firewall blocked our check. This does not automatically mean the site is unsafe.',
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

  if (illusion.exposedEndpoints > 0 || illusion.exposedVendors > 0) {
    const parts: string[] = [];
    if (illusion.exposedEndpoints > 0) {
      parts.push(
        `${illusion.exposedEndpoints} of ${illusion.totalEndpoints} web addresses/subdomains (like api, auth, or mail)`,
      );
    }
    if (illusion.exposedVendors > 0) {
      const names = saasVendors
        .filter((v) => v.verdict === 'PP_26_4956_EXPOSED')
        .slice(0, 3)
        .map((v) => v.name);
      parts.push(
        `${illusion.exposedVendors} of ${illusion.totalVendors} connected third-party apps${names.length ? ` (${names.join(', ')})` : ''}`,
      );
    }
    bullets.push({
      tone: 'warn',
      title: illusion.hasIllusion
        ? 'Hidden gap behind the front door ("The CDN Illusion")'
        : 'Other systems also need an upgrade',
      body: `${parts.join(' and ')} still use older encryption — even if the homepage looks green on simple checkers.`,
    });
  } else if (illusion.totalEndpoints > 0) {
    bullets.push({
      tone: 'good',
      title: 'All checked web addresses look consistent',
      body: `We did not find a gap between your homepage and the ${illusion.totalEndpoints} web address(es) we checked.`,
    });
  }

  if (localAudit) {
    const issueCount = localAudit.codeFindings.length;
    bullets.push({
      tone: issueCount > 0 ? 'warn' : 'good',
      title: `Developer laptop & code scan attached (${issueCount} item${issueCount === 1 ? '' : 's'})`,
      body:
        issueCount > 0
          ? `Found ${issueCount} older encryption settings inside local configs/code and ${localAudit.sshKeys.length} SSH key record(s). Private keys were never read.`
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
      body: 'Click "What To Fix First" for copy-paste fixes to hand your engineering team, or run `npx quantafeed` on a developer machine to check private code and SSH keys.',
    });
  }

  const headline = illusion.hasIllusion
    ? `Your homepage is protected, but parts of ${domain} behind the scenes still use older encryption.`
    : isPqcProtected(illusion.surfaceVerdict)
      ? `Good news — ${domain} is protected against future quantum decryption across the addresses we checked.`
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
    ...live.saasVendors.map((v) => v.verdict),
    ...(localAudit ? [localAudit.verdict] : []),
  ];
  const surfaceVerdict = worstVerdict(surfaceCandidates);
  const hasIllusion =
    isPqcProtected(edgeVerdict) &&
    (exposedEndpoints > 0 ||
      exposedVendors > 0 ||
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
        parts.push(`${localAudit.codeFindings.length} local/repo finding${localAudit.codeFindings.length === 1 ? '' : 's'}`);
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
