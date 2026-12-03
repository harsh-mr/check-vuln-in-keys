import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp, startServer, SERVER_VERSION } from './app.js';

export { createApp, startServer, SERVER_VERSION } from './app.js';
export type { CreateAppOptions, StartServerOptions, StartedServer } from './app.js';
export { SyncStore, isValidSyncCode, SYNC_CODE_REGEX, SYNC_TTL_MS } from './sync-store.js';

export const app = createApp();
export default app;

function isDirectEntrypoint(): boolean {
  const arg1 = process.argv[1];
  if (!arg1) return false;
  try {
    const selfPath = fileURLToPath(import.meta.url);
    return (
      path.resolve(arg1) === path.resolve(selfPath) ||
      fs.realpathSync(arg1) === fs.realpathSync(selfPath)
    );
  } catch {
    return false;
  }
}

if (isDirectEntrypoint()) {
  const port = Number(process.env.PORT ?? 3001);
  const defaultHost =
    process.env.RENDER ||
    process.env.RAILWAY_ENVIRONMENT ||
    process.env.NODE_ENV === 'production'
      ? '0.0.0.0'
      : '127.0.0.1';
  const host = process.env.HOST ?? defaultHost;

  startServer({ port, host })
    .then((started) => {
      console.log(
        `quantafeed API server v${SERVER_VERSION} listening on http://${started.host}:${started.port}`,
      );

      const shutdown = async () => {
        try {
          await started.close();
        } finally {
          process.exit(0);
        }
      };

      process.once('SIGINT', () => void shutdown());
      process.once('SIGTERM', () => void shutdown());
    })
    .catch((err) => {
      console.error('Failed to start quantafeed server:', err);
      process.exit(1);
    });
}
