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
