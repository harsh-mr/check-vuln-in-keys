/**
 * Crisp Swiss-architectural SVG status badge generator (`quantafeed | <domain>`).
 *
 * Strictly XSS-escaped XML output with dynamic monospace width measurement
 * so badges render sharply on GitHub READMEs, docs, and status pages.
 */

import type { ExposureReport, PqcVerdict, QuickHostResult } from '../types.js';

function escapeXml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function truncateLabel(input: string, maxChars: number): string {
  if (input.length <= maxChars) return input;
  return `${input.slice(0, Math.max(1, maxChars - 1))}…`;
}

function isExposureReport(data: ExposureReport | QuickHostResult): data is ExposureReport {
  return 'cdnIllusion' in data && 'overallVerdict' in data;
}

function resolveBadgeStatus(data: ExposureReport | QuickHostResult): {
  statusText: string;
  accentBg: string;
  accentText: string;
} {
  if (isExposureReport(data) && data.cdnIllusion.hasIllusion) {
    const exposedTotal = data.cdnIllusion.exposedEndpoints + data.cdnIllusion.exposedVendors;
    const checkedTotal = data.cdnIllusion.totalEndpoints + data.cdnIllusion.totalVendors;
    return {
      statusText: `CDN Illusion: ${exposedTotal}/${checkedTotal} Exposed`,
      accentBg: '#DC2626',
      accentText: '#FFFFFF',
    };
  }

  const verdict: PqcVerdict = isExposureReport(data) ? data.overallVerdict : data.verdict;

  switch (verdict) {
    case 'CNSA_2_READY':
      return {
        statusText: 'CNSA 2.0 Ready',
        accentBg: '#047857',
        accentText: '#FFFFFF',
      };
    case 'RFC_10024_HYBRID':
      return {
        statusText: 'RFC 10024 Hybrid',
        accentBg: '#0F766E',
        accentText: '#FFFFFF',
      };
    case 'CNSA_1_INTERIM':
      return {
        statusText: 'CNSA 1.0 Interim',
        accentBg: '#B45309',
        accentText: '#FFFFFF',
      };
    case 'PP_26_4956_EXPOSED':
      return {
        statusText: 'Classical ECC',
        accentBg: '#DC2626',
        accentText: '#FFFFFF',
      };
    case 'INCONCLUSIVE':
    default:
      return {
        statusText: 'Inconclusive',
        accentBg: '#475569',
        accentText: '#FFFFFF',
      };
  }
}

/**
 * Generates a self-contained, XSS-safe SVG status badge for a scanned domain or host.
 */
export function generateStatusBadgeSvg(
  domain: string,
  data: ExposureReport | QuickHostResult,
): string {
  const safeDomain = truncateLabel(domain.trim() || 'unknown', 42);
  const leftText = `quantafeed | ${safeDomain}`;
  const { statusText, accentBg, accentText } = resolveBadgeStatus(data);

  const escapedLeft = escapeXml(leftText);
  const escapedRight = escapeXml(statusText);
  const ariaLabel = escapeXml(`${leftText}: ${statusText}`);

  // Monospace character advance estimation for 11px IBM Plex Mono
  const charWidth = 6.7;
  const padX = 12;
  const leftWidth = Math.ceil(leftText.length * charWidth + padX * 2);
  const rightWidth = Math.ceil(statusText.length * charWidth + padX * 2);
  const totalWidth = leftWidth + rightWidth;
  const height = 24;
  const leftCenterX = (leftWidth / 2).toFixed(1);
  const rightCenterX = (leftWidth + rightWidth / 2).toFixed(1);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="${height}" viewBox="0 0 ${totalWidth} ${height}" role="img" aria-label="${ariaLabel}">`,
    `  <title>${ariaLabel}</title>`,
    `  <clipPath id="r"><rect width="${totalWidth}" height="${height}" rx="2" fill="#fff"/></clipPath>`,
    `  <g clip-path="url(#r)">`,
    `    <rect width="${leftWidth}" height="${height}" fill="#0F172A"/>`,
    `    <rect x="${leftWidth}" width="${rightWidth}" height="${height}" fill="${accentBg}"/>`,
    `    <rect x="${leftWidth}" width="1" height="${height}" fill="#FFFFFF" fill-opacity="0.18"/>`,
    `  </g>`,
    `  <g fill="#FFFFFF" text-anchor="middle" font-family="'IBM Plex Mono',ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace" font-size="11" font-weight="500">`,
    `    <text x="${leftCenterX}" y="16" fill="#E2E8F0">${escapedLeft}</text>`,
    `    <text x="${rightCenterX}" y="16" fill="${accentText}" font-weight="600">${escapedRight}</text>`,
    `  </g>`,
    `</svg>`,
  ].join('\n');
}

function resolveOgGrade(data: ExposureReport | QuickHostResult): {
  grade: string;
  headline: string;
  subline: string;
  groupLabel: string;
  accent: string;
  accentSoft: string;
} {
  if (isExposureReport(data)) {
    const groupLabel = data.apex.wire?.negotiatedGroup?.name ?? 'TLS 1.3 Probe';
    if (data.cdnIllusion.hasIllusion) {
      const exposedTotal = data.cdnIllusion.exposedEndpoints + data.cdnIllusion.exposedVendors;
      const checkedTotal = data.cdnIllusion.totalEndpoints + data.cdnIllusion.totalVendors;
      return {
        grade: 'C',
        headline: 'CDN Illusion Detected',
        subline: `Homepage uses ${groupLabel}, but ${exposedTotal} of ${checkedTotal} operational surfaces remain exposed.`,
        groupLabel,
        accent: '#F05A4E',
        accentSoft: 'rgba(240,90,78,0.16)',
      };
    }
    if (data.overallVerdict === 'CNSA_2_READY') {
      return {
        grade: 'A+',
        headline: 'CNSA 2.0 Quantum-Ready',
        subline: `Negotiates ${groupLabel} across verified public endpoints with zero classical ECC exposure.`,
        groupLabel,
        accent: '#10B981',
        accentSoft: 'rgba(16,185,129,0.16)',
      };
    }
    if (data.overallVerdict === 'RFC_10024_HYBRID') {
      return {
        grade: 'A',
        headline: 'RFC 10024 Hybrid PQC',
        subline: `Negotiates ${groupLabel} post-quantum hybrid key exchange on audited TLS 1.3 endpoints.`,
        groupLabel,
        accent: '#14B8A6',
        accentSoft: 'rgba(20,184,166,0.16)',
      };
    }
    if (data.overallVerdict === 'CNSA_1_INTERIM') {
      return {
        grade: 'C',
        headline: 'CNSA 1.0 Interim Stopgap',
        subline: `Uses ${groupLabel} — stronger than 256-bit ECC, but not yet upgraded to ML-KEM hybrid PQC.`,
        groupLabel,
        accent: '#F59E0B',
        accentSoft: 'rgba(245,158,11,0.16)',
      };
    }
    if (data.overallVerdict === 'PP_26_4956_EXPOSED') {
      return {
        grade: 'F',
        headline: 'Exposed to Quantum HNDL',
        subline: `Negotiates classical ${groupLabel} — flagged under NSA Advisory PP-26-4956.`,
        groupLabel,
        accent: '#EF4444',
        accentSoft: 'rgba(239,68,68,0.16)',
      };
    }
    return {
      grade: '—',
      headline: 'Probe Inconclusive',
      subline: 'Unable to complete automated TLS 1.3 handshake verification for this host.',
      groupLabel,
      accent: '#94A3B8',
      accentSoft: 'rgba(148,163,184,0.16)',
    };
  }

  const groupLabel = data.negotiatedGroup ?? (data.verdict === 'INCONCLUSIVE' ? 'Unverified' : 'Classical TLS');
  switch (data.verdict) {
    case 'CNSA_2_READY':
      return {
        grade: 'A+',
        headline: 'CNSA 2.0 Quantum-Ready',
        subline: `Live RFC 10024 wire probe negotiated ${groupLabel} (pure post-quantum ML-KEM).`,
        groupLabel,
        accent: '#10B981',
        accentSoft: 'rgba(16,185,129,0.16)',
      };
    case 'RFC_10024_HYBRID':
      return {
        grade: 'A',
        headline: 'RFC 10024 Hybrid PQC',
        subline: `Live TLS 1.3 wire probe negotiated ${groupLabel}. Run full scan to check hidden subdomains.`,
        groupLabel,
        accent: '#14B8A6',
        accentSoft: 'rgba(20,184,166,0.16)',
      };
    case 'CNSA_1_INTERIM':
      return {
        grade: 'C',
        headline: 'CNSA 1.0 Interim Stopgap',
        subline: `Live TLS probe negotiated ${groupLabel} — upgrade to X25519MLKEM768 for PQC protection.`,
        groupLabel,
        accent: '#F59E0B',
        accentSoft: 'rgba(245,158,11,0.16)',
      };
    case 'PP_26_4956_EXPOSED':
      return {
        grade: 'F',
        headline: 'Flagged Classical ECC / RSA',
        subline: `Live TLS probe negotiated ${groupLabel} — exposed under NSA Advisory PP-26-4956.`,
        groupLabel,
        accent: '#EF4444',
        accentSoft: 'rgba(239,68,68,0.16)',
      };
    case 'INCONCLUSIVE':
    default:
      return {
        grade: '—',
        headline: 'Live Check Pending',
        subline: 'Run a full QuantaFeed audit to inspect apex TLS, subdomains, SSH, JWKS, and email.',
        groupLabel,
        accent: '#94A3B8',
        accentSoft: 'rgba(148,163,184,0.16)',
      };
  }
}

/**
 * Generates a self-contained, XSS-safe 1200x630 Open Graph SVG social preview card
 * for shareable `/report/:domain` links (X, LinkedIn, Slack, Discord).
 */
export function generateOgCardSvg(
  domain: string,
  data: ExposureReport | QuickHostResult,
  options?: { gradeOverride?: string; scoreOverride?: number; customSubline?: string },
): string {
  const safeDomain = truncateLabel(domain.trim() || 'quantafeed.com', 38);
  const resolved = resolveOgGrade(data);
  const grade = options?.gradeOverride ?? resolved.grade;
  const subline = truncateLabel(options?.customSubline ?? resolved.subline, 96);
  const scoreBadge =
    typeof options?.scoreOverride === 'number' ? `${options.scoreOverride}/100` : resolved.groupLabel;

  const escDomain = escapeXml(safeDomain);
  const escGrade = escapeXml(grade);
  const escHeadline = escapeXml(resolved.headline);
  const escSubline = escapeXml(subline);
  const escGroup = escapeXml(truncateLabel(scoreBadge, 28));
  const escTitle = escapeXml(`${safeDomain} — QuantaFeed Quantum Safety Report (${grade})`);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="${escTitle}">`,
    `  <title>${escTitle}</title>`,
    `  <rect width="1200" height="630" fill="#0E0E10"/>`,
    `  <rect x="36" y="36" width="1128" height="558" rx="18" fill="#151518" stroke="#27272C" stroke-width="2"/>`,
    // Brand mark + header
    `  <g transform="translate(80,82)">`,
    `    <rect width="38" height="38" rx="9" fill="#F05A4E"/>`,
    `    <rect x="8" y="8" width="9" height="9" rx="2" fill="#FFFFFF"/>`,
    `    <rect x="21" y="8" width="9" height="9" rx="2" fill="#FFFFFF" fill-opacity="0.45"/>`,
    `    <rect x="8" y="21" width="9" height="9" rx="2" fill="#FFFFFF" fill-opacity="0.45"/>`,
    `    <rect x="21" y="21" width="9" height="9" rx="2" fill="#FFFFFF"/>`,
    `    <text x="54" y="26" fill="#F4F4F6" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="22" font-weight="700" letter-spacing="2">QUANTAFEED</text>`,
    `    <text x="240" y="25" fill="#8C8C96" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="16">· QUANTUM SAFETY &amp; NSA PP-26-4956 REPORT</text>`,
    `  </g>`,
    // Grade Medallion on right
    `  <g transform="translate(870,130)">`,
    `    <rect width="246" height="286" rx="16" fill="#101013" stroke="${resolved.accent}" stroke-width="2.5"/>`,
    `    <text x="123" y="48" text-anchor="middle" fill="#9A9AA6" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="14" letter-spacing="1.6">GRADE</text>`,
    `    <text x="123" y="182" text-anchor="middle" fill="${resolved.accent}" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="124" font-weight="800">${escGrade}</text>`,
    `    <rect x="24" y="218" width="198" height="40" rx="8" fill="${resolved.accentSoft}"/>`,
    `    <text x="123" y="244" text-anchor="middle" fill="${resolved.accent}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="15" font-weight="700">${escGroup}</text>`,
    `  </g>`,
    // Domain + status headline on left
    `  <g transform="translate(80,210)">`,
    `    <rect x="0" y="-34" width="290" height="32" rx="16" fill="${resolved.accentSoft}"/>`,
    `    <text x="16" y="-13" fill="${resolved.accent}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="14" font-weight="700">${escHeadline}</text>`,
    `    <text x="0" y="68" fill="#FFFFFF" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="52" font-weight="700">${escDomain}</text>`,
    `    <text x="0" y="128" fill="#B4B4BE" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="22">${escSubline}</text>`,
    `    <text x="0" y="196" fill="#7D7D88" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="16">Checks: RFC 10024 TLS 1.3 · Subdomains · DNSSEC · MTA-STS · OIDC/JWKS · SSH</text>`,
    `  </g>`,
    // Footer bar
    `  <line x1="80" y1="504" x2="1120" y2="504" stroke="#27272C" stroke-width="1.5"/>`,
    `  <text x="80" y="548" fill="#9A9AA6" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="18">quantafeed.com/report/${escDomain}</text>`,
    `  <text x="1120" y="548" text-anchor="end" fill="#E4E4EA" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="18">$ npx quantafeed-pqc-scan</text>`,
    `</svg>`,
  ].join('\n');
}
