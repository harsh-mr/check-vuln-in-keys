import net from 'node:net';
import type { Port25Status, TlsEndpointResult } from '../types.js';
import { buildTlsRemediations } from '../policy/nsa-pp26-4956.js';
import { validatePublicHostname } from './ssrf-guard.js';
import { classifyTlsWireTrace, probeTlsOnSocket } from './tls-wire.js';

export interface SmtpStarttlsResult {
  supported: boolean;
  port: number;
  status: Port25Status;
  tlsResult?: TlsEndpointResult;
  error?: string;
}

type SmtpStage = 'greeting' | 'ehlo' | 'starttls' | 'upgrading';

/**
 * Probes an SMTP server (default port 25, or 587) for `STARTTLS` support and,
 * if advertised, upgrades the raw TCP socket directly into `probeTlsOnSocket`
 * to inspect TLS 1.3 RFC 10024 post-quantum key exchange.
 *
 * Gracefully detects outbound port 25 egress blocking (`EACCES`, `EHOSTUNREACH`,
 * `ENETUNREACH`, timeouts) without throwing or misgrading unreachable ports.
 */
export async function probeSmtpStarttls(
  host: string,
  port = 25,
  timeoutMs = 2500,
): Promise<SmtpStarttlsResult> {
  let targetHost = host.trim();
  let pinnedIp: string;

  try {
    const validated = await validatePublicHostname(host);
    targetHost = validated.hostname;
    pinnedIp = validated.ip;
  } catch (err) {
    return {
      supported: false,
      port,
      status: 'skipped',
      error: err instanceof Error ? err.message : String(err),
    };
  }

  const startedAt = Date.now();

  return new Promise((resolve) => {
    let settled = false;
    let connected = false;
    let stage: SmtpStage = 'greeting';
    let lineBuf = '';
    let starttlsAdvertised = false;

    const socket = net.connect({ host: pinnedIp, port });
    socket.setNoDelay(true);

    const finish = (result: SmtpStarttlsResult, destroySocket = true) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (destroySocket) {
        try {
          socket.destroy();
        } catch {
          // ignore
        }
      }
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({
        supported: false,
        port,
        status: connected ? 'open' : 'timeout',
        error: connected
          ? `SMTP STARTTLS negotiation timed out after ${timeoutMs}ms`
          : `SMTP connection to ${targetHost}:${port} timed out after ${timeoutMs}ms (port ${port} egress may be filtered)`,
      });
    }, timeoutMs);

    socket.once('connect', () => {
      connected = true;
    });

    const onError = (err: NodeJS.ErrnoException) => {
      const code = err.code ?? '';
      let status: Port25Status;
      if (
        code === 'EACCES' ||
        code === 'EPERM' ||
        code === 'EHOSTUNREACH' ||
        code === 'ENETUNREACH'
      ) {
        status = 'egress_blocked';
      } else if (code === 'ETIMEDOUT') {
        status = 'timeout';
      } else if (!connected && port === 25 && code === 'ECONNREFUSED') {
        status = 'egress_blocked';
      } else {
        status = connected ? 'open' : 'timeout';
      }

      finish({
        supported: false,
        port,
        status,
        error: err.message,
      });
    };

    const onEnd = () => {
      if (stage === 'upgrading') return;
      finish({
        supported: false,
        port,
        status: connected ? 'open' : 'timeout',
        error: 'SMTP server closed connection unexpectedly',
      });
    };

    let upgrading = false;

    const handleSmtpLine = (line: string) => {
      // SMTP multi-line replies have '-' after the 3-digit status code; final line has ' ' (or bare 3 digits)
      const match = /^(\d{3})([ -])?(.*)$/.exec(line);
      if (!match) return;
      const code = Number(match[1]);
      const sep = match[2] ?? ' ';
      const rest = match[3] ?? '';
      const isFinal = sep !== '-';

      if (stage === 'greeting') {
        if (!isFinal) return;
        if (code !== 220) {
          finish({
            supported: false,
            port,
            status: 'open',
            error: `Unexpected SMTP greeting: ${line}`,
          });
          return;
        }
        stage = 'ehlo';
        socket.write('EHLO quantafeed.local\r\n');
        return;
      }

      if (stage === 'ehlo') {
        if (code === 250 && /\bSTARTTLS\b/i.test(rest)) {
          starttlsAdvertised = true;
        }
        if (!isFinal) return;
        if (code !== 250) {
          finish({
            supported: false,
            port,
            status: 'open',
            error: `EHLO rejected: ${line}`,
          });
          return;
        }
        if (!starttlsAdvertised) {
          try {
            socket.write('QUIT\r\n');
          } catch {
            // ignore
          }
          finish({
            supported: false,
            port,
            status: 'open',
            error: 'SMTP server did not advertise STARTTLS',
          });
          return;
        }
        stage = 'starttls';
        socket.write('STARTTLS\r\n');
        return;
      }

      if (stage === 'starttls') {
        if (!isFinal) return;
        if (code !== 220) {
          finish({
            supported: false,
            port,
            status: 'open',
            error: `STARTTLS command rejected: ${line}`,
          });
          return;
        }

        // Hand off raw upgraded TCP socket directly to the pure-TS TLS 1.3 PQC wire prober
        stage = 'upgrading';
        upgrading = true;
        clearTimeout(timer);
        socket.removeListener('data', onData);
        socket.removeListener('error', onError);
        socket.removeListener('end', onEnd);

        const remainingMs = Math.max(1200, timeoutMs - (Date.now() - startedAt) + 1200);
        void probeTlsOnSocket(socket, targetHost, port, pinnedIp, remainingMs)
          .then((wire) => {
            const { verdict, severity, summary, errorCode } = classifyTlsWireTrace(wire);
            const remediations = buildTlsRemediations(targetHost, undefined, wire, undefined);
            const tlsResult: TlsEndpointResult = {
              host: targetHost,
              port,
              role: 'mx',
              verdict,
              severity,
              wire,
              errorCode,
              summary,
              remediations,
            };
            finish(
              {
                supported: true,
                port,
                status: 'open',
                tlsResult,
              },
              false,
            );
          })
          .catch((err: unknown) => {
            finish({
              supported: true,
              port,
              status: 'open',
              error: err instanceof Error ? err.message : String(err),
            });
          });
      }
    };

    const onData = (chunk: Buffer) => {
      if (upgrading) return;
      lineBuf += chunk.toString('utf8');
      if (lineBuf.length > 16384) {
        finish({
          supported: false,
          port,
          status: 'open',
          error: 'SMTP response exceeded 16 KB',
        });
        return;
      }

      let idx: number;
      while ((idx = lineBuf.indexOf('\n')) !== -1) {
        const rawLine = lineBuf.slice(0, idx).replace(/\r$/, '');
        lineBuf = lineBuf.slice(idx + 1);
        handleSmtpLine(rawLine);
        if (settled || upgrading) return;
      }
    };

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
  });
}
