export type CliCommand =
  | 'scan'
  | 'domain'
  | 'ssh'
  | 'github'
  | 'verify'
  | 'network'
  | 'fix'
  | 'init-ci'
  | 'help'
  | 'version';

export type VerifyKind = 'tls' | 'dkim' | 'jwks';

export type FailOnThreshold = 'exposed' | 'interim';

export interface ParsedCliArgs {
  command: CliCommand;
  verifyKind?: VerifyKind;
  target?: string;
  prod?: string;
  selector?: string;
  sha256?: string;
  oldKid?: string;
  newKid?: string;
  pqOnly?: string;
  control?: string;
  bigChain?: string;
  h3?: string;
  bigDns?: string;
  submit: boolean;
  saveBaseline?: string;
  diffBaseline?: string;
  baseline?: string;
  apply: boolean;
  includeCoordinated: boolean;
  forceUnsafe: boolean;
  markdown: boolean;
  json: boolean;
  cbom: boolean;
  out?: string;
  ci: boolean;
  failOn?: FailOnThreshold;
  allowInconclusive: boolean;
  demo: boolean;
  sync?: string;
  server: string;
  serverExplicit: boolean;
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
export const DEFAULT_NETWORK_SUBMIT_SERVER_URL = 'http://localhost:3001';

export function parseCliArgs(rawArgv: string[]): ParsedCliArgs {
  const argv = rawArgv[0] === '--' ? rawArgv.slice(1) : rawArgv;
  const parsed: ParsedCliArgs = {
    command: 'scan',
    submit: false,
    apply: false,
    includeCoordinated: false,
    forceUnsafe: false,
    markdown: false,
    json: false,
    cbom: false,
    ci: false,
    allowInconclusive: false,
    demo: false,
    server: DEFAULT_SERVER_URL,
    serverExplicit: false,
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
      case '--markdown':
      case '--md':
        parsed.markdown = true;
        break;
      case '--cbom':
        parsed.cbom = true;
        break;
      case '--apply':
        parsed.apply = true;
        break;
      case '--dry-run':
        parsed.apply = false;
        break;
      case '--include-coordinated':
        parsed.includeCoordinated = true;
        break;
      case '--force-unsafe':
        parsed.forceUnsafe = true;
        break;
      case '--prod': {
        const val = readValue('--prod');
        if (val !== undefined) parsed.prod = val.trim();
        break;
      }
      case '--selector': {
        const val = readValue('--selector');
        if (val !== undefined) parsed.selector = val.trim();
        break;
      }
      case '--sha256': {
        const val = readValue('--sha256');
        if (val !== undefined) parsed.sha256 = val.trim();
        break;
      }
      case '--old-kid': {
        const val = readValue('--old-kid');
        if (val !== undefined) parsed.oldKid = val.trim();
        break;
      }
      case '--new-kid': {
        const val = readValue('--new-kid');
        if (val !== undefined) parsed.newKid = val.trim();
        break;
      }
      case '--save-baseline': {
        const val = readValue('--save-baseline');
        if (val !== undefined) parsed.saveBaseline = val.trim();
        break;
      }
      case '--diff-baseline': {
        const val = readValue('--diff-baseline');
        if (val !== undefined) parsed.diffBaseline = val.trim();
        break;
      }
      case '--baseline': {
        const val = readValue('--baseline');
        if (val !== undefined) parsed.baseline = val.trim();
        break;
      }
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
        if (val !== undefined) {
          parsed.server = val.trim().replace(/\/+$/, '');
          parsed.serverExplicit = true;
        }
        break;
      }
      case '--submit':
        parsed.submit = true;
        break;
      case '--pq-only': {
        const val = readValue('--pq-only');
        if (val !== undefined) parsed.pqOnly = val.trim();
        break;
      }
      case '--control': {
        const val = readValue('--control');
        if (val !== undefined) parsed.control = val.trim();
        break;
      }
      case '--big-chain': {
        const val = readValue('--big-chain');
        if (val !== undefined) parsed.bigChain = val.trim();
        break;
      }
      case '--h3': {
        const val = readValue('--h3');
        if (val !== undefined) parsed.h3 = val.trim();
        break;
      }
      case '--big-dns': {
        const val = readValue('--big-dns');
        if (val !== undefined) parsed.bigDns = val.trim();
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
    } else if (first === 'fix') {
      parsed.command = 'fix';
      parsed.target = positionals[1];
    } else if (first === 'init-ci') {
      parsed.command = 'init-ci';
      parsed.target = positionals[1];
    } else if (first === 'network') {
      parsed.command = 'network';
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
    } else if (first === 'verify') {
      parsed.command = 'verify';
      const sub = positionals[1]?.toLowerCase();
      if (sub === 'tls' || sub === 'dkim' || sub === 'jwks') {
        parsed.verifyKind = sub;
        parsed.target = positionals[2];
      } else {
        parsed.errors.push(
          `Invalid verify target '${positionals[1] ?? ''}'. Expected: verify tls <host> | verify dkim <domain> --selector <sel> | verify jwks <domain-or-url>.`,
        );
      }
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
    '  quantafeed [scan] [path]                         Audit local toolchain, ~/.ssh pubkeys & repo offline',
    '  quantafeed fix [path] [--apply]                  Dependency-aware auto-patcher (dry-run unified diff by default)',
    '  quantafeed init-ci [--out <file>]                Generate offline GitHub Actions PQC regression-gate workflow',
    '  quantafeed network [--json] [--submit]           Test current network path for PQ & classical TLS (defaults to quantafeed.com)',
    '  quantafeed domain <domain>                       Live full-stack domain audit (CDN Illusion, subdomains, email, SaaS)',
    '  quantafeed verify tls <staging> [--prod <prod>]  Pre-cutover TLS check (ML-KEM + classical fallback + IW10)',
    '  quantafeed verify dkim <domain> --selector <s>   Pre-cutover live DKIM split-TXT reassembly & SHA-256 check',
    '  quantafeed verify jwks <domain|url>              Pre-cutover JWKS zero-logout dual-key rollover check',
    '  quantafeed ssh <host> [--port 22]                Live SSH KEXINIT post-quantum probe (mlkem768x25519-sha256)',
    '  quantafeed github <@user|owner/repo>             Audit GitHub user SSH .keys OR public repo tarball',
    '',
    'FLAGS',
    '  --apply                             Apply safe fixes to disk in `quantafeed fix` (default is dry-run)',
    '  --include-coordinated               Include coordinated fixes (Dockerfiles, JWT alg, DB schema widening)',
    '  --force-unsafe                      Bypass OpenSSL < 3.5 / OpenSSH < 9.9 dependency holds in `fix`',
    '  --baseline <file>                   Compare repo scan against `.quantafeed-baseline.json` (CI fails ONLY on new debt)',
    '  --save-baseline <file>              Save baseline snapshot (repo `.quantafeed-baseline.json` or domain snapshot)',
    '  --diff-baseline <file>              Compare live `domain` scan against saved baseline (Before -> After proof)',
    '  --submit                            Opt-in anonymous count submission in `network` (OFF by default; uses --server)',
    '  --pq-only / --control / --big-chain / --h3 / --big-dns   Override QUANTAFEED_NETTEST_* endpoints in `network`',
    '  --json                              Emit machine-readable JSON to stdout (droppable into Web UI)',
    '  --markdown, --md                    Emit copy-paste Markdown PR comment / proof receipt',
    '  --cbom                              Emit CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON',
    '  --out, -o <file>                    Write JSON, CBOM, unified `.patch`, or CI workflow file to disk',
    '  --prod <host>                       Production host to diff against in `verify tls`',
    '  --selector <name> [--sha256 <hex>]  DKIM selector and optional expected public-key SHA-256 for `verify dkim`',
    '  --old-kid <kid> --new-kid <kid>     Expected overlapping key IDs for `verify jwks`',
    '  --ci                                Non-interactive CI mode (defaults to --fail-on exposed)',
    '  --fail-on <exposed|interim>         Exit with code 2 when verdict breaches threshold',
    '  --allow-inconclusive                Do not fail CI when live scan could not reach a verdict',
    '  --demo                              Run instant offline demo (no network required)',
    '  --sync <code>                       Push local metadata to browser session (prompts with privacy manifest)',
    '  --server <url>                      Server URL (default: https://www.quantafeed.com for --sync, http://localhost:3001 for `network --submit`)',
    '  --yes, -y                           Auto-confirm sync privacy manifest (non-interactive)',
    '  --ui [--port 3001]                  Launch local Web UI on 127.0.0.1:<port> pre-loaded with local scan',
    '  --port, -p <port>                   Port for `ssh` (default 22) or `--ui` (default 3001)',
    '  --skip-tools / --skip-ssh / --skip-repo   Skip individual Layer 2 local scanners',
    '  --no-color                          Disable ANSI colors (also respects NO_COLOR env var)',
    '  --version, -v                       Print version',
    '  --help, -h                          Show this help',
    '',
    'EXAMPLES',
    '  npx quantafeed-pqc-scan fix                                              # Dry-run smart diff (checks Dockerfiles first)',
    '  npx quantafeed-pqc-scan fix --apply                                      # Apply safe config/IaC patches locally',
    '  npx quantafeed-pqc-scan network                                          # Test your network path for PQ TLS (X25519MLKEM768)',
    '  npx quantafeed-pqc-scan scan . --save-baseline .quantafeed-baseline.json # Snapshot current repo debt',
    '  npx quantafeed-pqc-scan scan . --baseline .quantafeed-baseline.json --ci # Fail CI ONLY on new weak crypto',
    '  npx quantafeed-pqc-scan init-ci -o .github/workflows/quantafeed-pqc.yml  # Generate offline GitHub Action',
    '  npx quantafeed-pqc-scan verify tls staging.acme.com --prod api.acme.com',
  ].join('\n');
}
