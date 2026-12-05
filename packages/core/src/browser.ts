/**
 * Browser-safe entrypoint for `@quantafeed/core/browser`.
 * Must NEVER import Node.js built-ins (`net`, `tls`, `fs`, `dns`, `child_process`, etc.).
 */
export * from './types.js';
export * from './scanners/paste-inspector.js';
export * from './scanners/repo-fixer.js';
export * from './scanners/repo-baseline.js';
export * from './discovery/dkim-migrator.js';
export * from './export/proof-diff.js';
