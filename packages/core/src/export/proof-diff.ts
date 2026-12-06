/**
 * 100% Browser-Safe Before / After Proof & Baseline Snapshot Diff Engine.
 *
 * Strictly Zero-Trust:
 * - Stores ONLY public scan summaries (domain, score, grade, endpoint verdicts, DNS/DKIM sizes).
 * - Encodes baselines as compact stateless URL-safe tokens so Before/After proof survives
 *   reloads and server restarts with zero database or tracking cookies.
 * - Uses ZERO Node.js built-ins so `@quantafeed/core/browser` bundles cleanly.
 */

import type {
  BaselineDkimSnapshot,
  BaselineEndpointSnapshot,
  BaselineSnapshot,
  ExposureReport,
  PqcVerdict,
  ProofDiffItem,
  ProofSafetyCheck,
  ScanProofDiff,
} from '../types.js';
import {
  decodeBase64Bytes,
  decodeUtf8Bytes,
  encodeBase64Url,
  encodeUtf8Bytes,
} from '../scanners/paste-inspector.js';

const VERDICT_RANK: Record<PqcVerdict, number> = {
  PP_26_4956_EXPOSED: 0,
  INCONCLUSIVE: 1,
  CNSA_1_INTERIM: 2,
  RFC_10024_HYBRID: 3,
  CNSA_2_READY: 4,
};

const VERDICT_LABEL: Record<PqcVerdict, string> = {
  CNSA_2_READY: 'CNSA 2.0 Ready',
  RFC_10024_HYBRID: 'Hybrid ML-KEM',
  CNSA_1_INTERIM: 'CNSA 1.0 Interim',
  PP_26_4956_EXPOSED: 'Quantum-Exposed',
  INCONCLUSIVE: 'Inconclusive',
};

function fmtEndpointState(ep: BaselineEndpointSnapshot): string {
  const label = VERDICT_LABEL[ep.verdict] ?? ep.verdict;
  return ep.group ? `${label} (${ep.group})` : label;
}

export const QUIC_INITIAL_PACKET_BYTES = 1200;
export const QUIC_ANTI_AMPLIFICATION_FACTOR = 3;
/** RFC 9000 §8.1: before address validation, a QUIC server may send at most 3× the bytes received (~3,600 B for a 1,200 B Initial). */
export const QUIC_ANTI_AMPLIFICATION_BYTES =
  QUIC_INITIAL_PACKET_BYTES * QUIC_ANTI_AMPLIFICATION_FACTOR;

export interface QuicAntiAmplificationCheck {
  clientInitialBytes: number;
  budgetBytes: number;
  firstFlightBytes: number;
  fits: boolean;
  extraRoundTrip: boolean;
  excessBytes: number;
  flag?: 'extra round trip on HTTP/3';
  detail: string;
}

/**
 * Evaluates a TLS 1.3 server first flight against the QUIC / HTTP/3 anti-amplification
 * budget (RFC 9000 §8.1: 3× received bytes prior to client address validation, ~3,600 B
 * for a minimum 1,200 B QUIC Initial).
 */
export function evaluateQuicAntiAmplification(
  firstFlightBytes: number,
  clientInitialBytes = QUIC_INITIAL_PACKET_BYTES,
): QuicAntiAmplificationCheck {
  const safeInitial = Math.max(1200, Math.round(clientInitialBytes));
  const budgetBytes = safeInitial * QUIC_ANTI_AMPLIFICATION_FACTOR;
  const safeFlight = Math.max(0, Math.round(firstFlightBytes));
  const fits = safeFlight <= budgetBytes;
  const excessBytes = Math.max(0, safeFlight - budgetBytes);
  return {
    clientInitialBytes: safeInitial,
    budgetBytes,
    firstFlightBytes: safeFlight,
    fits,
    extraRoundTrip: !fits,
    excessBytes,
    ...(fits ? {} : { flag: 'extra round trip on HTTP/3' as const }),
    detail: fits
      ? `~${safeFlight.toLocaleString('en-US')} B first flight fits within the ${budgetBytes.toLocaleString('en-US')} B HTTP/3 QUIC 3× anti-amplification limit (RFC 9000 §8.1).`
      : `~${safeFlight.toLocaleString('en-US')} B first flight exceeds the ${budgetBytes.toLocaleString('en-US')} B HTTP/3 QUIC 3× anti-amplification limit (RFC 9000 §8.1) by ${excessBytes.toLocaleString('en-US')} B — extra round trip on HTTP/3.`,
  };
}

/**
 * Extracts a compact, public-only baseline snapshot from a completed `ExposureReport`.
 */
export function extractBaselineSnapshot(
  report: ExposureReport,
  score: number,
  grade: string,
): BaselineSnapshot {
  const apexBudget = report.apex.cert?.sizeBudget;
  const apex: BaselineEndpointSnapshot = {
    host: report.apex.host,
    verdict: report.apex.verdict,
    ...(report.apex.wire?.negotiatedGroup?.name
      ? { group: report.apex.wire.negotiatedGroup.name }
      : {}),
    ...(apexBudget
      ? {
          chainWireBytes: apexBudget.chainWireBytes,
          withMlkemFirstFlightBytes: apexBudget.withMlkemFirstFlightBytes,
          fitsIw10WithMlkem: apexBudget.fitsIw10WithMlkem,
          fitsQuicAntiAmpWithMlkem:
            apexBudget.fitsQuicAntiAmpWithMlkem ??
            apexBudget.withMlkemFirstFlightBytes <= QUIC_ANTI_AMPLIFICATION_BYTES,
        }
      : {}),
    ...(report.apex.wire?.middleboxDropDetected ? { middleboxDrop: true } : {}),
  };

  // Cap subdomains at 40 to keep shareable baseline tokens compact (< 3 KB)
  const subdomains: BaselineEndpointSnapshot[] = report.subdomains.slice(0, 40).map((s) => {
    const sb = s.cert?.sizeBudget;
    return {
      host: s.host,
      verdict: s.verdict,
      ...(s.wire?.negotiatedGroup?.name ? { group: s.wire.negotiatedGroup.name } : {}),
      ...(sb
        ? {
            chainWireBytes: sb.chainWireBytes,
            withMlkemFirstFlightBytes: sb.withMlkemFirstFlightBytes,
            fitsIw10WithMlkem: sb.fitsIw10WithMlkem,
            fitsQuicAntiAmpWithMlkem:
              sb.fitsQuicAntiAmpWithMlkem ??
              sb.withMlkemFirstFlightBytes <= QUIC_ANTI_AMPLIFICATION_BYTES,
          }
        : {}),
      ...(s.wire?.middleboxDropDetected ? { middleboxDrop: true } : {}),
    };
  });

  const dkim: BaselineDkimSnapshot[] = report.emailDns.dkim.slice(0, 12).map((d) => ({
    selector: d.selector,
    keyType: d.keyType,
    keyBits: d.keyBits ?? 0,
    verdict: d.verdict,
    ...(d.reassemblyValid !== undefined ? { reassemblyValid: d.reassemblyValid } : {}),
  }));

  const identityKeyCount = report.identity
    ? report.identity.providers.reduce((sum, p) => sum + p.keys.length, 0)
    : undefined;

  return {
    version: 1,
    domain: report.domain.toLowerCase(),
    scannedAt: report.scannedAt,
    score: Math.max(0, Math.min(100, Math.round(score))),
    grade,
    overallVerdict: report.overallVerdict,
    cdnIllusion: report.cdnIllusion.hasIllusion,
    apex,
    subdomains,
    dnssecEnabled: report.emailDns.dnssec.enabled,
    dnssecVerdict: report.emailDns.dnssec.verdict,
    ...(report.emailDns.dnssec.sizeCheck?.dnskeyResponseBytes !== undefined
      ? { dnskeyBytes: report.emailDns.dnssec.sizeCheck.dnskeyResponseBytes }
      : {}),
    ...(report.emailDns.dnssec.sizeCheck?.tcpFallbackStatus
      ? { dnsTcpStatus: report.emailDns.dnssec.sizeCheck.tcpFallbackStatus }
      : {}),
    ...(report.emailDns.mtaSts.mode ? { mtaStsMode: report.emailDns.mtaSts.mode } : {}),
    dkim,
    ...(report.identity ? { identityVerdict: report.identity.verdict } : {}),
    ...(identityKeyCount !== undefined ? { identityKeyCount } : {}),
  };
}

/**
 * Encodes a `BaselineSnapshot` into a compact URL-safe base64url token (`qf1.<payload>`).
 */
export function encodeBaselineToken(snapshot: BaselineSnapshot): string {
  const json = JSON.stringify(snapshot);
  return `qf1.${encodeBase64Url(encodeUtf8Bytes(json))}`;
}

/**
 * Decodes and validates a `qf1.<payload>` baseline token safely.
 */
export function decodeBaselineToken(token: string): BaselineSnapshot | null {
  const trimmed = token.trim();
  if (!trimmed.startsWith('qf1.') || trimmed.length > 24_000) return null;
  const bytes = decodeBase64Bytes(trimmed.slice(4));
  if (!bytes || bytes.length === 0) return null;
  try {
    const parsed = JSON.parse(decodeUtf8Bytes(bytes)) as Partial<BaselineSnapshot>;
    if (
      parsed &&
      parsed.version === 1 &&
      typeof parsed.domain === 'string' &&
      parsed.domain.length > 0 &&
      typeof parsed.scannedAt === 'string' &&
      typeof parsed.score === 'number' &&
      typeof parsed.grade === 'string' &&
      parsed.apex &&
      typeof parsed.apex.host === 'string' &&
      Array.isArray(parsed.subdomains) &&
      Array.isArray(parsed.dkim)
    ) {
      return parsed as BaselineSnapshot;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Computes a structured Before → After proof diff plus post-upgrade safety verification checks.
 */
export function computeProofDiff(
  before: BaselineSnapshot,
  after: BaselineSnapshot,
): ScanProofDiff {
  const improved: ProofDiffItem[] = [];
  const regressed: ProofDiffItem[] = [];

  const pushVerdictChange = (
    area: ProofDiffItem['area'],
    target: string,
    beforeVerdict: PqcVerdict,
    afterVerdict: PqcVerdict,
    beforeLabel: string,
    afterLabel: string,
  ) => {
    const bRank = VERDICT_RANK[beforeVerdict] ?? 1;
    const aRank = VERDICT_RANK[afterVerdict] ?? 1;
    if (aRank > bRank) {
      improved.push({ area, target, before: beforeLabel, after: afterLabel, direction: 'improved' });
    } else if (aRank < bRank) {
      regressed.push({ area, target, before: beforeLabel, after: afterLabel, direction: 'regressed' });
    }
  };

  // 1. Apex TLS
  pushVerdictChange(
    'Website',
    after.apex.host,
    before.apex.verdict,
    after.apex.verdict,
    fmtEndpointState(before.apex),
    fmtEndpointState(after.apex),
  );

  // 2. Subdomains
  const beforeSubs = new Map(before.subdomains.map((s) => [s.host.toLowerCase(), s]));
  for (const afterSub of after.subdomains) {
    const prev = beforeSubs.get(afterSub.host.toLowerCase());
    if (!prev) continue;
    pushVerdictChange(
      'Subdomain',
      afterSub.host,
      prev.verdict,
      afterSub.verdict,
      fmtEndpointState(prev),
      fmtEndpointState(afterSub),
    );
  }

  // 3. DNSSEC
  if (before.dnssecEnabled !== after.dnssecEnabled || before.dnssecVerdict !== after.dnssecVerdict) {
    pushVerdictChange(
      'DNSSEC',
      after.domain,
      before.dnssecVerdict,
      after.dnssecVerdict,
      before.dnssecEnabled ? VERDICT_LABEL[before.dnssecVerdict] : 'Unsigned',
      after.dnssecEnabled ? VERDICT_LABEL[after.dnssecVerdict] : 'Unsigned',
    );
  }

  // 4. MTA-STS
  const mtaRank = (m?: string) => (m === 'enforce' ? 2 : m === 'testing' ? 1 : 0);
  if (mtaRank(after.mtaStsMode) > mtaRank(before.mtaStsMode)) {
    improved.push({
      area: 'MTA-STS',
      target: `mta-sts.${after.domain}`,
      before: before.mtaStsMode ?? 'none',
      after: after.mtaStsMode ?? 'none',
      direction: 'improved',
    });
  } else if (mtaRank(after.mtaStsMode) < mtaRank(before.mtaStsMode)) {
    regressed.push({
      area: 'MTA-STS',
      target: `mta-sts.${after.domain}`,
      before: before.mtaStsMode ?? 'none',
      after: after.mtaStsMode ?? 'none',
      direction: 'regressed',
    });
  }

  // 5. DKIM selectors (compare matching selectors + newly added strong selectors vs removed weak ones)
  const beforeDkim = new Map(before.dkim.map((d) => [d.selector.toLowerCase(), d]));
  const afterDkim = new Map(after.dkim.map((d) => [d.selector.toLowerCase(), d]));
  for (const [sel, cur] of afterDkim.entries()) {
    const prev = beforeDkim.get(sel);
    if (prev) {
      if (cur.keyBits > prev.keyBits || VERDICT_RANK[cur.verdict] > VERDICT_RANK[prev.verdict]) {
        improved.push({
          area: 'DKIM',
          target: `${cur.selector}._domainkey`,
          before: `${prev.keyType.toUpperCase()}-${prev.keyBits}`,
          after: `${cur.keyType.toUpperCase()}-${cur.keyBits}`,
          direction: 'improved',
        });
      } else if (cur.keyBits < prev.keyBits || VERDICT_RANK[cur.verdict] < VERDICT_RANK[prev.verdict]) {
        regressed.push({
          area: 'DKIM',
          target: `${cur.selector}._domainkey`,
          before: `${prev.keyType.toUpperCase()}-${prev.keyBits}`,
          after: `${cur.keyType.toUpperCase()}-${cur.keyBits}`,
          direction: 'regressed',
        });
      }
      if (prev.reassemblyValid !== false && cur.reassemblyValid === false) {
        regressed.push({
          area: 'DKIM',
          target: `${cur.selector}._domainkey`,
          before: 'Valid split TXT',
          after: 'Broken TXT reassembly',
          direction: 'regressed',
        });
      }
    } else if (cur.keyBits >= 2048 && cur.reassemblyValid !== false) {
      improved.push({
        area: 'DKIM',
        target: `${cur.selector}._domainkey`,
        before: 'Not published',
        after: `${cur.keyType.toUpperCase()}-${cur.keyBits} (verified)`,
        direction: 'improved',
      });
    }
  }
  for (const [sel, prev] of beforeDkim.entries()) {
    if (!afterDkim.has(sel) && prev.keyBits <= 1024 && afterDkim.size > 0) {
      improved.push({
        area: 'DKIM',
        target: `${prev.selector}._domainkey`,
        before: `Weak ${prev.keyType.toUpperCase()}-${prev.keyBits}`,
        after: 'Retired',
        direction: 'improved',
      });
    }
  }

  // 6. Login Tokens / JWKS
  if (before.identityVerdict && after.identityVerdict) {
    pushVerdictChange(
      'Logins',
      `${after.domain} JWKS`,
      before.identityVerdict,
      after.identityVerdict,
      VERDICT_LABEL[before.identityVerdict],
      VERDICT_LABEL[after.identityVerdict],
    );
  }

  // Post-Upgrade Safety Checks (confirming the change did not introduce breakage)
  const safetyChecks: ProofSafetyCheck[] = [];

  // Middlebox drop check across apex + subdomains
  const droppedHosts = [after.apex, ...after.subdomains].filter((e) => e.middleboxDrop);
  safetyChecks.push({
    id: 'middlebox-clean',
    label: 'ML-KEM middlebox & firewall health',
    status: droppedHosts.length === 0 ? 'pass' : 'fail',
    detail:
      droppedHosts.length === 0
        ? 'No TLS middlebox drops detected across apex or scanned subdomains.'
        : `Large ML-KEM ClientHello dropped on ${droppedHosts.map((h) => h.host).join(', ')}.`,
  });

  // IW10 cert chain check
  if (after.apex.chainWireBytes !== undefined) {
    const fits = after.apex.fitsIw10WithMlkem !== false;
    const prevBytes = before.apex.chainWireBytes;
    const deltaText =
      prevBytes !== undefined && prevBytes !== after.apex.chainWireBytes
        ? ` (${after.apex.chainWireBytes > prevBytes ? '+' : ''}${after.apex.chainWireBytes - prevBytes} B vs baseline)`
        : '';
    safetyChecks.push({
      id: 'tls-iw10',
      label: 'TLS cert chain vs 14.6 KB IW10 burst budget',
      status: fits ? 'pass' : 'warn',
      detail: fits
        ? `${after.apex.chainWireBytes.toLocaleString('en-US')} B wire chain${deltaText} fits cleanly inside 14,600 B first-burst budget with ML-KEM.`
        : `${after.apex.chainWireBytes.toLocaleString('en-US')} B wire chain${deltaText} exceeds 14,600 B IW10 with ML-KEM (adds an extra RTT).`,
    });

    const flightForQuic =
      after.apex.withMlkemFirstFlightBytes ?? after.apex.chainWireBytes + 1440;
    const quicCheck = evaluateQuicAntiAmplification(flightForQuic);
    safetyChecks.push({
      id: 'quic-anti-amp',
      label: 'HTTP/3 QUIC 3× anti-amplification budget (RFC 9000 §8.1)',
      status: quicCheck.fits ? 'pass' : 'warn',
      detail: quicCheck.detail,
    });
  }

  // DNS 1,232 B + TCP/53 check
  if (after.dnskeyBytes !== undefined || after.dnsTcpStatus) {
    const overUdp = after.dnskeyBytes !== undefined && after.dnskeyBytes > 1232;
    const tcpRefused = after.dnsTcpStatus === 'refused';
    safetyChecks.push({
      id: 'dns-mtu-tcp',
      label: 'DNSSEC 1,232 B UDP limit & TCP/53 fallback',
      status: tcpRefused ? 'fail' : overUdp ? 'warn' : 'pass',
      detail: tcpRefused
        ? `Authoritative TCP/53 refused connections (${after.dnskeyBytes ?? '?'} B DNSKEY) — large DNSSEC replies will fail.`
        : overUdp
          ? `DNSKEY answer is ${after.dnskeyBytes?.toLocaleString('en-US')} B (> 1,232 B UDP) — relies on TCP/53 (${after.dnsTcpStatus ?? 'unverified'}).`
          : `${after.dnskeyBytes !== undefined ? `${after.dnskeyBytes.toLocaleString('en-US')} / 1,232 B DNSKEY · ` : ''}TCP/53 ${after.dnsTcpStatus === 'open' ? 'answered cleanly' : after.dnsTcpStatus ?? 'checked'}.`,
    });
  }

  // DKIM split-TXT reassembly health
  if (after.dkim.length > 0) {
    const broken = after.dkim.filter((d) => d.reassemblyValid === false);
    safetyChecks.push({
      id: 'dkim-reassembly',
      label: 'DKIM split-TXT reassembly health',
      status: broken.length === 0 ? 'pass' : 'fail',
      detail:
        broken.length === 0
          ? `All ${after.dkim.length} published DKIM selector(s) reassemble cleanly into valid public keys.`
          : `Broken DKIM TXT reassembly on ${broken.map((d) => `${d.selector}._domainkey`).join(', ')}.`,
    });
  }

  const scoreDelta = after.score - before.score;
  const outcome: ScanProofDiff['outcome'] =
    regressed.length > 0 && scoreDelta <= 0
      ? 'regressed'
      : scoreDelta > 0 || improved.length > 0
        ? 'improved'
        : regressed.length > 0
          ? 'regressed'
          : 'unchanged';

  const summary =
    outcome === 'improved'
      ? `${after.domain} improved from ${before.score}/100 (${before.grade}) to ${after.score}/100 (${after.grade}) (+${Math.max(0, scoreDelta)} pts) with ${improved.length} verified upgrade(s)${regressed.length > 0 ? ` and ${regressed.length} regression(s) to review` : ' and zero regressions'}.`
      : outcome === 'regressed'
        ? `${after.domain} regressed from ${before.score}/100 (${before.grade}) to ${after.score}/100 (${after.grade}) (${scoreDelta} pts) — ${regressed.length} issue(s) need attention.`
        : `${after.domain} remains at ${after.score}/100 (${after.grade}) since ${before.scannedAt.slice(0, 10)} — no verdict changes detected yet.`;

  return {
    domain: after.domain,
    beforeScannedAt: before.scannedAt,
    afterScannedAt: after.scannedAt,
    beforeScore: before.score,
    afterScore: after.score,
    scoreDelta,
    beforeGrade: before.grade,
    afterGrade: after.grade,
    outcome,
    improved,
    regressed,
    safetyChecks,
    summary,
  };
}

/**
 * Generates a copy-paste GitHub-Flavored Markdown Before → After Proof Receipt
 * suitable for PR descriptions, Jira/Linear tickets, and compliance evidence.
 */
export function buildProofDiffMarkdown(
  diff: ScanProofDiff,
  siteOrigin = 'https://www.quantafeed.com',
): string {
  const origin = siteOrigin.replace(/\/+$/, '');
  const deltaStr = diff.scoreDelta > 0 ? `+${diff.scoreDelta}` : `${diff.scoreDelta}`;
  const lines: string[] = [
    `## Post-Quantum Upgrade Verification Receipt — \`${diff.domain}\``,
    '',
    `> **Result:** ${diff.summary}`,
    '',
    `| Metric | Before (${diff.beforeScannedAt.slice(0, 10)}) | After (${diff.afterScannedAt.slice(0, 10)}) | Change |`,
    '| --- | --- | --- | --- |',
    `| **Quantum Safety Score** | ${diff.beforeScore}/100 (${diff.beforeGrade}) | **${diff.afterScore}/100 (${diff.afterGrade})** | **${deltaStr} pts** |`,
    '',
  ];

  if (diff.improved.length > 0) {
    lines.push('### Verified Upgrades');
    lines.push('| Area | Target | Before | After |');
    lines.push('| --- | --- | --- | --- |');
    for (const item of diff.improved) {
      lines.push(`| ${item.area} | \`${item.target}\` | ${item.before} | **${item.after}** |`);
    }
    lines.push('');
  }

  if (diff.regressed.length > 0) {
    lines.push('### Regressions Detected');
    lines.push('| Area | Target | Before | After |');
    lines.push('| --- | --- | --- | --- |');
    for (const item of diff.regressed) {
      lines.push(`| ${item.area} | \`${item.target}\` | ${item.before} | ⚠️ ${item.after} |`);
    }
    lines.push('');
  }

  if (diff.safetyChecks.length > 0) {
    lines.push('### Post-Upgrade Breakage Checks');
    for (const check of diff.safetyChecks) {
      const icon = check.status === 'pass' ? '✅' : check.status === 'warn' ? '⚠️' : '❌';
      lines.push(`- ${icon} **${check.label}:** ${check.detail}`);
    }
    lines.push('');
  }

  lines.push(
    `[![Quantum Safety Status](${origin}/badge/${encodeURIComponent(diff.domain)}.svg)](${origin}/report/${encodeURIComponent(diff.domain)})`,
  );
  lines.push('');
  lines.push(
    `_Verified live via [QuantaFeed](${origin}/report/${encodeURIComponent(diff.domain)}) (Zero-Trust public probe · NSA PP-26-4956 / IETF RFC 10024)._`,
  );

  return lines.join('\n');
}
