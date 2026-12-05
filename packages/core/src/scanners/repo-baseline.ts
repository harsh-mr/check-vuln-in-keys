/**
 * 100% Browser-Safe CI Repository Baseline & Regression Gate Engine.
 *
 * Strictly Zero-Trust:
 * - Fingerprints findings by `(id, file, category, normalized snippet)` so adding lines
 *   above a legacy finding never causes spurious CI failures.
 * - Accepts known legacy crypto debt in `.quantafeed-baseline.json` while failing CI
 *   ONLY when a PR introduces NEW quantum-vulnerable crypto.
 * - Keeps `category === 'compatibility'` advisories non-blocking while surfacing new
 *   compatibility risks clearly in PR review comments.
 */

import type {
  CodeFinding,
  LocalAndRepoAudit,
  PqcVerdict,
  RepoBaselineComparison,
  RepoBaselineDocument,
  RepoBaselineEntry,
} from '../types.js';
import { encodeUtf8Bytes, sha256Hex } from './paste-inspector.js';

/**
 * Computes a line-number-independent stable fingerprint for a repository finding.
 */
export function fingerprintCodeFinding(finding: Pick<CodeFinding, 'id' | 'file' | 'category' | 'snippet'>): string {
  const normalizedFile = finding.file.replace(/\\/g, '/').replace(/^\.\//, '');
  const normalizedSnippet = finding.snippet.trim().replace(/\s+/g, ' ');
  const key = `${finding.id}|${normalizedFile}|${finding.category}|${normalizedSnippet}`;
  return sha256Hex(encodeUtf8Bytes(key)).slice(0, 16);
}

/**
 * Generates a `.quantafeed-baseline.json` document from a local or GitHub repo audit.
 */
export function createRepoBaseline(audit: LocalAndRepoAudit): RepoBaselineDocument {
  const seen = new Set<string>();
  const entries: RepoBaselineEntry[] = [];

  for (const f of audit.codeFindings) {
    const fingerprint = fingerprintCodeFinding(f);
    if (seen.has(fingerprint)) continue;
    seen.add(fingerprint);
    entries.push({
      fingerprint,
      id: f.id,
      file: f.file.replace(/\\/g, '/'),
      category: f.category,
      algorithm: f.algorithm,
      verdict: f.verdict,
    });
  }

  return {
    version: 1,
    generatedAt: audit.scannedAt,
    targetLabel: audit.targetLabel,
    entries,
  };
}

function breachesFailOn(verdict: PqcVerdict, failOn: 'exposed' | 'interim'): boolean {
  if (failOn === 'exposed') return verdict === 'PP_26_4956_EXPOSED';
  return verdict === 'PP_26_4956_EXPOSED' || verdict === 'CNSA_1_INTERIM';
}

/**
 * Compares the current repository scan against a committed `.quantafeed-baseline.json`.
 * Returns CI gate pass/fail status plus a ready-to-post GitHub PR comment in Markdown.
 */
export function compareRepoAgainstBaseline(
  audit: LocalAndRepoAudit,
  baseline: RepoBaselineDocument,
  failOn: 'exposed' | 'interim' = 'exposed',
): RepoBaselineComparison {
  const baselineByFp = new Map(baseline.entries.map((e) => [e.fingerprint, e]));
  const currentFingerprints = new Set<string>();

  const newBlockingFindings: CodeFinding[] = [];
  const newCompatibilityFindings: CodeFinding[] = [];
  let knownDebtCount = 0;

  for (const f of audit.codeFindings) {
    const fp = fingerprintCodeFinding(f);
    currentFingerprints.add(fp);

    if (baselineByFp.has(fp)) {
      knownDebtCount += 1;
      continue;
    }

    if (f.category === 'compatibility') {
      newCompatibilityFindings.push(f);
    } else if (breachesFailOn(f.verdict, failOn)) {
      newBlockingFindings.push(f);
    } else {
      // Non-blocking interim/info finding when failOn === 'exposed'
      newCompatibilityFindings.push(f);
    }
  }

  const resolvedEntries = baseline.entries.filter((e) => !currentFingerprints.has(e.fingerprint));
  const passesCiGate = newBlockingFindings.length === 0;

  const summary = passesCiGate
    ? resolvedEntries.length > 0
      ? `CI gate PASSED: 0 new quantum regressions introduced, ${resolvedEntries.length} legacy item(s) resolved (${knownDebtCount} baseline item(s) remaining).`
      : `CI gate PASSED: 0 new quantum regressions introduced (${knownDebtCount} baseline item(s) accepted).`
    : `CI gate FAILED: ${newBlockingFindings.length} new quantum-vulnerable finding(s) introduced outside .quantafeed-baseline.json.`;

  const md: string[] = [
    `## QuantaFeed PQC CI Check — ${passesCiGate ? '✅ Passed' : '❌ New Regressions Found'}`,
    '',
    `> ${summary}`,
    '',
    `| Metric | Count |`,
    '| --- | ---: |',
    `| New blocking regressions (\`--fail-on ${failOn}\`) | **${newBlockingFindings.length}** |`,
    `| New upgrade-risk advisories (non-blocking) | ${newCompatibilityFindings.length} |`,
    `| Legacy baseline debt resolved | ${resolvedEntries.length > 0 ? `**-${resolvedEntries.length}**` : '0'} |`,
    `| Accepted baseline items remaining | ${knownDebtCount} |`,
    '',
  ];

  if (newBlockingFindings.length > 0) {
    md.push('### ❌ New Quantum Regressions (Fix Before Merging)');
    md.push('| Location | Algorithm | Finding | Watch out for |');
    md.push('| --- | --- | --- | --- |');
    for (const f of newBlockingFindings) {
      md.push(
        `| \`${f.file}:${f.line}\` | \`${f.algorithm}\` | ${f.message} | ${f.remediation.watchOutFor ?? '—'} |`,
      );
    }
    md.push('');
    md.push('Run `npx quantafeed-pqc-scan fix` locally to preview safe auto-patches.');
    md.push('');
  }

  if (newCompatibilityFindings.length > 0) {
    md.push('### ⚠️ New Upgrade-Risk Advisories (Non-Blocking)');
    for (const f of newCompatibilityFindings) {
      md.push(`- **\`${f.file}:${f.line}\` (${f.algorithm}):** ${f.message}`);
    }
    md.push('');
  }

  if (resolvedEntries.length > 0) {
    md.push('### 🎉 Baseline Debt Resolved');
    for (const r of resolvedEntries.slice(0, 10)) {
      md.push(`- Resolved \`${r.algorithm}\` in \`${r.file}\``);
    }
    if (resolvedEntries.length > 10) {
      md.push(`- …and ${resolvedEntries.length - 10} more resolved item(s).`);
    }
    md.push('');
    md.push(
      'Refresh your committed baseline with `npx quantafeed-pqc-scan --save-baseline .quantafeed-baseline.json` to lock in your progress.',
    );
    md.push('');
  }

  md.push(
    '_Audited offline inside CI via [QuantaFeed](https://www.quantafeed.com) (Zero-Trust · NSA PP-26-4956 / RFC 10024)._',
  );

  return {
    baselineGeneratedAt: baseline.generatedAt,
    totalCurrent: audit.codeFindings.length,
    knownDebtCount,
    newBlockingFindings,
    newCompatibilityFindings,
    resolvedEntries,
    passesCiGate,
    summary,
    markdownComment: md.join('\n'),
  };
}

/**
 * Returns a ready-to-commit `.github/workflows/quantafeed-pqc.yml` template that
 * runs offline inside GitHub Actions using `.quantafeed-baseline.json` (zero telemetry).
 */
export function buildGithubActionWorkflowYaml(baselineFile = '.quantafeed-baseline.json'): string {
  return `name: QuantaFeed PQC Regression Gate

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  pull-requests: write

jobs:
  pqc-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: "22"

      - name: Run QuantaFeed offline PQC baseline gate
        id: qf
        continue-on-error: true
        run: |
          npx --yes quantafeed-pqc-scan scan . \\
            --skip-tools --skip-ssh \\
            --baseline ${baselineFile} \\
            --ci --fail-on exposed \\
            --markdown > quantafeed-pr-comment.md
          echo "exit_code=$?" >> "$GITHUB_OUTPUT"

      - name: Publish job summary
        if: always()
        run: cat quantafeed-pr-comment.md >> "$GITHUB_STEP_SUMMARY"

      - name: Export updated CycloneDX 1.6 CBOM artifact
        if: always()
        run: npx --yes quantafeed-pqc-scan scan . --skip-tools --skip-ssh --cbom -o cbom.cdx.json

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: quantafeed-cbom
          path: cbom.cdx.json

      - name: Enforce PQC baseline gate
        if: steps.qf.outputs.exit_code != '0'
        run: exit \${{ steps.qf.outputs.exit_code }}
`;
}
