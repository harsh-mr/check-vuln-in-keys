import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function nettestMockDevPlugin(): Plugin {
  return {
    name: 'quantafeed-nettest-mock',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const rawUrl = req.url ?? '';
        const [pathname = '', query = ''] = rawUrl.split('?');

        if (/^\/nettest\/mock\/cf-trace\/?$/i.test(pathname)) {
          const params = new URLSearchParams(query);
          const kex = params.get('kex') ?? 'X25519MLKEM768';
          const http = params.get('http') ?? 'http/3';
          const tls = params.get('tls') ?? 'TLSv1.3';
          res.setHeader('Content-Type', 'text/plain; charset=utf-8');
          res.setHeader('Timing-Allow-Origin', '*');
          res.setHeader('Access-Control-Allow-Origin', '*');
          res.setHeader('Cache-Control', 'no-store');
          res.statusCode = 200;
          res.end(
            [
              'fl=dev-mock',
              'h=quantafeed.com',
              'ip=203.0.113.1',
              'ts=1796544327.000',
              'visit_scheme=https',
              'uag=dev-mock',
              'colo=DEV',
              `http=${http}`,
              'loc=ZZ',
              `tls=${tls}`,
              `kex=${kex}`,
              '',
            ].join('\n'),
          );
          return;
        }

        const match = /^\/nettest\/mock\/(ok|fail|timeout)(?:\/probe\.json)?\/?$/i.exec(pathname);
        if (!match) {
          next();
          return;
        }
        const mode = match[1]!.toLowerCase();
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Timing-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'no-store');

        if (mode === 'ok') {
          res.statusCode = 200;
          res.end(JSON.stringify({ ok: true, mock: 'ok', group: 'X25519MLKEM768' }));
          return;
        }
        if (mode === 'fail') {
          res.statusCode = 502;
          res.end(JSON.stringify({ ok: false, mock: 'fail', reason: 'Simulated fast failure' }));
          return;
        }
        const params = new URLSearchParams(query);
        const delayRaw = Number.parseInt(params.get('delay') ?? '8000', 10);
        const delayMs = Number.isFinite(delayRaw) ? Math.max(50, Math.min(15_000, delayRaw)) : 8000;
        const timer = setTimeout(() => {
          if (res.writableEnded) return;
          res.statusCode = 504;
          res.end(JSON.stringify({ ok: false, mock: 'timeout' }));
        }, delayMs);
        req.on('close', () => clearTimeout(timer));
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), nettestMockDevPlugin()],
  resolve: {
    alias: {
      '@quantafeed/core/browser': path.resolve(__dirname, '../../packages/core/src/browser.ts'),
    },
  },
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:3001',
        changeOrigin: true,
      },
      '/badge': {
        target: 'http://127.0.0.1:3001',
        changeOrigin: true,
      },
    },
  },
});
