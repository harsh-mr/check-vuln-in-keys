export type CliCommand = 'scan' | 'domain' | 'ssh' | 'github' | 'help' | 'version';

export type FailOnThreshold = 'exposed' | 'interim';

export interface ParsedCliArgs {
  command: CliCommand;
  target?: string;
  json: boolean;
  cbom: boolean;
  out?: string;
  ci: boolean;
  failOn?: FailOnThreshold;
  allowInconclusive: boolean;
  demo: boolean;
  sync?: string;
  server: string;
  yes: boolean;
  ui: boolean;
  port?: number;
  maxSubdomains?: number;
  skipTools: boolean;
  skipSsh: boolean;
  skipRepo: boolean;
  noColor: boolean;
  errors: string[];
}

const DEFAULT_SERVER_URL = 'https://www.quantafeed.com';

export function parseCliArgs(rawArgv: string[]): ParsedCliArgs {
  const argv = rawArgv[0] === '--' ? rawArgv.slice(1) : rawArgv;
  const parsed: ParsedCliArgs = {
    command: 'scan',
    json: false,
    cbom: false,
    ci: false,
    allowInconclusive: false,
    demo: false,
    server: DEFAULT_SERVER_URL,
    yes: false,
    ui: false,
    skipTools: false,
    skipSsh: false,
    skipRepo: false,
    noColor: false,
    errors: [],
  };

  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;

    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }

    const readValue = (flagName: string): string | undefined => {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        return arg.slice(eqIdx + 1);
      }
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('-')) {
        parsed.errors.push(`Missing value for ${flagName}`);
        return undefined;
      }
      i += 1;
      return next;
    };

    const flag = arg.includes('=') ? arg.slice(0, arg.indexOf('=')) : arg;

    switch (flag) {
      case '-h':
      case '--help':
        parsed.command = 'help';
        return parsed;
      case '-v':
      case '--version':
        parsed.command = 'version';
        return parsed;
      case '--json':
        parsed.json = true;
        break;
      case '--cbom':
        parsed.cbom = true;
        break;
      case '-o':
      case '--out': {
        const val = readValue(flag);
        if (val !== undefined) parsed.out = val;
        break;
      }
      case '--ci':
        parsed.ci = true;
        break;
      case '--fail-on': {
        const val = readValue('--fail-on')?.toLowerCase();
        if (val === 'exposed' || val === 'interim') {
          parsed.failOn = val;
        } else if (val !== undefined) {
          parsed.errors.push(
            `Invalid --fail-on value '${val}'. Expected 'exposed' or 'interim'.`,
          );
        }
        break;
      }
      case '--allow-inconclusive':
        parsed.allowInconclusive = true;
        break;
      case '--demo':
        parsed.demo = true;
        break;
      case '--sync': {
        const val = readValue('--sync');
        if (val !== undefined) parsed.sync = val.trim();
        break;
      }
      case '--server': {
        const val = readValue('--server');
        if (val !== undefined) parsed.server = val.trim().replace(/\/+$/, '');
        break;
      }
      case '-y':
      case '--yes':
        parsed.yes = true;
        break;
      case '--ui':
        parsed.ui = true;
        break;
      case '-p':
      case '--port': {
        const val = readValue(flag);
        if (val !== undefined) {
          const num = Number.parseInt(val, 10);
          if (!Number.isFinite(num) || num < 1 || num > 65535) {
            parsed.errors.push(`Invalid port '${val}'. Expected an integer between 1 and 65535.`);
          } else {
            parsed.port = num;
          }
        }
        break;
      }
      case '--max-subdomains': {
        const val = readValue('--max-subdomains');
        if (val !== undefined) {
          const num = Number.parseInt(val, 10);
          if (!Number.isFinite(num) || num < 1 || num > 25) {
            parsed.errors.push(`Invalid --max-subdomains '${val}'. Expected 1..25.`);
          } else {
            parsed.maxSubdomains = num;
          }
        }
        break;
      }
      case '--skip-tools':
        parsed.skipTools = true;
        break;
      case '--skip-ssh':
        parsed.skipSsh = true;
        break;
      case '--skip-repo':
        parsed.skipRepo = true;
        break;
      case '--no-color':
        parsed.noColor = true;
        break;
      default:
        if (arg.startsWith('-')) {
          parsed.errors.push(`Unknown option: ${arg}`);
        } else {
          positionals.push(arg);
        }
        break;
    }
  }

  if (parsed.ci && !parsed.failOn) {
    parsed.failOn = 'exposed';
  }

  if (positionals.length > 0) {
    const first = positionals[0]!;
    if (first === 'scan') {
      parsed.command = 'scan';
      parsed.target = positionals[1];
    } else if (first === 'domain') {
      parsed.command = 'domain';
      parsed.target = positionals[1];
    } else if (first === 'ssh') {
      parsed.command = 'ssh';
      parsed.target = positionals[1];
    } else if (first === 'github') {
      parsed.command = 'github';
      parsed.target = positionals[1];
    } else if (first === 'help') {
      parsed.command = 'help';
    } else {
      // Default command: `quantafeed [path]`
      parsed.command = 'scan';
      parsed.target = first;
    }
  }

  return parsed;
}

export function renderHelpText(version: string): string {
  return [
    `quantafeed v${version} — Post-Quantum Cryptography & NSA PP-26-4956 Exposure Scanner`,
    'Offline by default · Zero telemetry · Private keys are NEVER read',
    '',
    'USAGE',
    '  quantafeed [scan] [path]               Audit local toolchain, ~/.ssh pubkeys & repo offline',
    '  quantafeed domain <domain>             Live full-stack domain audit (CDN Illusion, subdomains, email, SaaS)',
    '  quantafeed ssh <host> [--port 22]      Live SSH KEXINIT post-quantum probe (mlkem768x25519-sha256)',
    '  quantafeed github <@user|owner/repo>   Audit GitHub user SSH .keys OR public repo tarball',
    '',
    'FLAGS',
    '  --json                              Emit machine-readable JSON to stdout (droppable into Web UI)',
    '  --cbom                              Emit CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON',
    '  --out, -o <file>                    Write JSON or CBOM report to disk',
    '  --ci                                Non-interactive CI mode (defaults to --fail-on exposed)',
    '  --fail-on <exposed|interim>         Exit with code 2 when verdict breaches threshold',
    '                                      (domain/ssh: exit 3 when no verdict could be reached)',
    '  --allow-inconclusive                Do not fail CI when the scan could not reach a verdict',
    '  --demo                              Run instant offline demo (no network required)',
    '  --sync <code>                       Push local metadata to browser session (prompts with privacy manifest)',
    '  --server <url>                      Sync bridge server URL (default: https://www.quantafeed.com)',
    '  --yes, -y                           Auto-confirm sync privacy manifest (non-interactive)',
    '  --ui [--port 3001]                  Launch local Web UI on 127.0.0.1:<port> pre-loaded with local scan',
    '  --port, -p <port>                   Port for `ssh` (default 22) or `--ui` (default 3001)',
    '  --skip-tools / --skip-ssh / --skip-repo   Skip individual Layer 2 local scanners',
    '  --no-color                          Disable ANSI colors (also respects NO_COLOR env var)',
    '  --version, -v                       Print CLI version',
    '  --help, -h                          Show this help',
    '',
    'EXAMPLES',
    '  npx quantafeed-pqc-scan                          # Offline local machine + current repo audit',
    '  npx quantafeed-pqc-scan --ui                     # Launch local Web UI preloaded with findings',
    '  npx quantafeed-pqc-scan domain cloudflare.com    # Live TLS 1.3 RFC 10024 + CDN Illusion scan',
    '  npx quantafeed-pqc-scan ssh github.com           # Check SSH KEXINIT for ML-KEM hybrid support',
    '  npx quantafeed-pqc-scan github @torvalds         # Audit public SSH keys on github.com/torvalds.keys',
    '  npx quantafeed-pqc-scan github owner/repo --json # Scan a public GitHub repo tarball',
    '  npx quantafeed-pqc-scan --sync PQ-7K9M           # Bridge local scan into an open browser tab',
    '  npx quantafeed-pqc-scan --ci --fail-on exposed --cbom -o cbom.json',
  ].join('\n');
}
