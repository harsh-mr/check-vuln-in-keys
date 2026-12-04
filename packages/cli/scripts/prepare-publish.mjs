import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const cliDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(cliDir, '../..');
const webDistSrc = path.join(repoRoot, 'apps/web/dist');
const webDistDest = path.join(cliDir, 'web-dist');
const rootLicense = path.join(repoRoot, 'LICENSE');
const cliLicense = path.join(cliDir, 'LICENSE');

// Copy root LICENSE into package root for npm tarball
if (fs.existsSync(rootLicense)) {
  fs.copyFileSync(rootLicense, cliLicense);
}

// Copy built Web UI into packages/cli/web-dist so `npx quantafeed-pqc-scan --ui` works offline out of the box
if (fs.existsSync(path.join(webDistSrc, 'index.html'))) {
  fs.rmSync(webDistDest, { recursive: true, force: true });
  fs.cpSync(webDistSrc, webDistDest, {
    recursive: true,
    filter: (src) => {
      const base = path.basename(src);
      // Exclude non-essential large marketing/extension assets from CLI tarball
      return base !== 'og-card.png' && base !== 'quantafeed-extension.zip';
    },
  });
  console.log('[quantafeed] Bundled apps/web/dist -> packages/cli/web-dist');
} else {
  console.warn('[quantafeed] apps/web/dist not found; skipping web-dist bundle (run pnpm build first).');
}
