import dns from 'node:dns';
import net from 'node:net';
import { domainToASCII } from 'node:url';

/**
 * Reserved / internal / non-public DNS suffixes blocked from public scanning
 * to prevent SSRF against internal corporate or cloud infrastructure.
 */
const BLOCKED_SUFFIXES = [
  '.local',
  '.internal',
  '.localhost',
  '.arpa',
  '.localdomain',
  '.lan',
  '.home',
  '.intranet',
  '.corp',
];

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;

export class SsrfBlockedError extends Error {
  readonly code = 'SSRF_BLOCKED' as const;
  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

/**
 * Normalizes a user-supplied domain or URL string into a lowercase RFC 1123 public FQDN.
 * Strips scheme, path/query/fragment, port, and trailing dot.
 * Rejects raw IP literals, single-label names, and reserved internal suffixes.
 */
export function normalizeDomainInput(raw: string): string {
  if (typeof raw !== 'string') {
    throw new Error('Domain input must be a non-empty string');
  }

  let input = raw.trim();
  if (!input) {
    throw new Error('Domain input cannot be empty');
  }

  // Reject embedded whitespace or ASCII control characters
  if (/[\s\x00-\x1f\x7f]/.test(input)) {
    throw new Error(`Invalid domain "${raw}": contains whitespace or control characters`);
  }

  // Strip URI scheme if present (e.g. https://, tls://, ssh://)
  input = input.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');

  // Strip path, query, fragment
  const cutIdx = input.search(/[/?#]/);
  if (cutIdx !== -1) {
    input = input.slice(0, cutIdx);
  }

  // Reject userinfo / email addresses
  if (input.includes('@')) {
    throw new Error(`Invalid domain "${raw}": userinfo or email addresses are not valid hostnames`);
  }

  // Handle bracketed IPv6 literals (e.g. [::1]:443) so they are cleanly rejected as raw IPs
  if (input.startsWith('[')) {
    const closeBracket = input.indexOf(']');
    const inner = closeBracket !== -1 ? input.slice(1, closeBracket) : input.slice(1);
    if (net.isIP(inner) !== 0) {
      throw new SsrfBlockedError(`Raw IP address "${inner}" is not permitted; provide a public domain name`);
    }
    throw new Error(`Invalid domain "${raw}": malformed bracketed host`);
  }

  // Check for raw IPv6 before stripping port (multiple colons)
  const colonCount = (input.match(/:/g) ?? []).length;
  if (colonCount > 1) {
    const withoutZone = input.split('%')[0] ?? input;
    if (net.isIP(withoutZone) !== 0) {
      throw new SsrfBlockedError(`Raw IP address "${input}" is not permitted; provide a public domain name`);
    }
    throw new Error(`Invalid domain "${raw}": unexpected colons in hostname`);
  }

  // Strip optional :port
  if (colonCount === 1) {
    const colonIdx = input.indexOf(':');
    const portPart = input.slice(colonIdx + 1);
    if (!/^\d{1,5}$/.test(portPart)) {
      throw new Error(`Invalid port "${portPart}" in "${raw}"`);
    }
    const portNum = Number(portPart);
    if (portNum < 1 || portNum > 65535) {
      throw new Error(`Port out of range (${portNum}) in "${raw}"`);
    }
    input = input.slice(0, colonIdx);
  }

  // Strip a single trailing root dot (FQDN notation)
  if (input.endsWith('.')) {
    input = input.slice(0, -1);
  }

  input = input.toLowerCase();
  if (!input) {
    throw new Error(`Invalid domain "${raw}": empty hostname after normalization`);
  }

  // Reject raw IPv4 (standard dotted quad)
  if (net.isIP(input) !== 0) {
    throw new SsrfBlockedError(`Raw IP address "${input}" is not permitted; provide a public domain name`);
  }

  // Convert Unicode IDN to Punycode ASCII if needed
  let ascii = input;
  if (/[^\x00-\x7f]/.test(input)) {
    ascii = domainToASCII(input).toLowerCase();
    if (!ascii) {
      throw new Error(`Invalid internationalized domain name "${raw}"`);
    }
  }

  if (net.isIP(ascii) !== 0) {
    throw new SsrfBlockedError(`Raw IP address "${ascii}" is not permitted; provide a public domain name`);
  }

  if (ascii.length > 253) {
    throw new Error(`Invalid domain "${raw}": exceeds 253-character DNS limit`);
  }

  // Reject empty labels (leading dot or consecutive dots)
  if (ascii.startsWith('.') || ascii.includes('..')) {
    throw new Error(`Invalid domain "${raw}": contains empty DNS label`);
  }

  const labels = ascii.split('.');
  if (labels.length < 2) {
    throw new SsrfBlockedError(
      `Invalid domain "${raw}": single-label hostnames are not permitted; provide a public FQDN`,
    );
  }

  for (const label of labels) {
    if (!LABEL_RE.test(label)) {
      throw new Error(`Invalid domain "${raw}": label "${label}" violates RFC 1123`);
    }
  }

  const tld = labels[labels.length - 1] ?? '';
  if (!TLD_RE.test(tld)) {
    throw new SsrfBlockedError(
      `Invalid domain "${raw}": TLD "${tld}" is invalid (numeric/IP-like suffixes are rejected)`,
    );
  }

  for (const suffix of BLOCKED_SUFFIXES) {
    if (ascii.endsWith(suffix)) {
      throw new SsrfBlockedError(
        `Blocked non-public domain "${ascii}": reserved suffix "${suffix}" is not permitted`,
      );
    }
  }

  return ascii;
}

/**
 * Checks whether an IPv4 octet tuple falls in any private, loopback, link-local,
 * CGNAT, multicast, test-net, or reserved range.
 */
function isPrivateOrReservedIpv4Octets(a: number, b: number, c: number, _d: number): boolean {
  // 0.0.0.0/8 ("this network")
  if (a === 0) return true;
  // 10.0.0.0/8 (RFC 1918)
  if (a === 10) return true;
  // 100.64.0.0/10 (CGNAT, RFC 6598)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 127.0.0.0/8 (loopback)
  if (a === 127) return true;
  // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (RFC 1918)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 0) return true;
  // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 0 && c === 2) return true;
  // 192.168.0.0/16 (RFC 1918)
  if (a === 192 && b === 168) return true;
  // 198.18.0.0/15 (benchmarking)
  if (a === 198 && (b === 18 || b === 19)) return true;
  // 198.51.100.0/24 (TEST-NET-2)
  if (a === 198 && b === 51 && c === 100) return true;
  // 203.0.113.0/24 (TEST-NET-3)
  if (a === 203 && b === 0 && c === 113) return true;
  // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved & broadcast 255.255.255.255)
  if (a >= 224) return true;

  return false;
}

/**
 * Expands a valid IPv6 address (including `::` shorthand and embedded dotted-quad IPv4)
 * into its 8 big-endian 16-bit groups. Returns null on parse error.
 */
function parseIpv6Groups(ip: string): number[] | null {
  let addr = ip.toLowerCase();

  // Handle embedded dotted-quad IPv4 suffix (e.g. ::ffff:127.0.0.1)
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const v4Part = addr.slice(lastColon + 1);
    const octets = v4Part.split('.').map((part) => Number(part));
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
      return null;
    }
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = addr.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const parts = side.split(':');
    const out: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      out.push(parseInt(part, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parseSide(halves[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(halves[0]!);
  const right = parseSide(halves[1]!);
  if (!left || !right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * Returns `true` if `ip` is private, loopback, link-local, CGNAT, multicast,
 * reserved, IPv4-mapped private IPv6, or unparseable (fail-closed).
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  if (typeof ip !== 'string') return true;

  let clean = ip.trim();
  if (!clean) return true;

  // Strip IPv6 bracket wrapper and zone index (%eth0)
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) {
    clean = clean.slice(0, zoneIdx);
  }

  const family = net.isIP(clean);
  if (family === 0) {
    return true; // Fail closed on malformed IP strings
  }

  if (family === 4) {
    const parts = clean.split('.').map((n) => Number(n));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return true;
    }
    return isPrivateOrReservedIpv4Octets(parts[0]!, parts[1]!, parts[2]!, parts[3]!);
  }

  // IPv6
  const g = parseIpv6Groups(clean);
  if (!g) return true;

  const [g0, g1, g2, g3, g4, g5, g6, g7] = g as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];

  // Unspecified ::/128
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 0) {
    return true;
  }
  // Loopback ::1/128
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1) {
    return true;
  }
  // IPv4-mapped ::ffff:0:0/96 -> inspect embedded IPv4
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isPrivateOrReservedIpv4Octets((g6 >> 8) & 0xff, g6 & 0xff, (g7 >> 8) & 0xff, g7 & 0xff);
  }
  // IPv4-translated ::ffff:0:0:0/96 -> inspect embedded IPv4
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return isPrivateOrReservedIpv4Octets((g6 >> 8) & 0xff, g6 & 0xff, (g7 >> 8) & 0xff, g7 & 0xff);
  }
  // Deprecated IPv4-compatible ::/96
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return true;
  }
  // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return isPrivateOrReservedIpv4Octets((g6 >> 8) & 0xff, g6 & 0xff, (g7 >> 8) & 0xff, g7 & 0xff);
  }
  // NAT64 local-use 64:ff9b:1::/48
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) {
    return true;
  }
  // 6to4 2002::/16 -> inspect embedded IPv4 in g1:g2
  if (g0 === 0x2002) {
    if (isPrivateOrReservedIpv4Octets((g1 >> 8) & 0xff, g1 & 0xff, (g2 >> 8) & 0xff, g2 & 0xff)) {
      return true;
    }
  }
  // Discard prefix 100::/64
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) {
    return true;
  }
  // Documentation 2001:db8::/32
  if (g0 === 0x2001 && g1 === 0x0db8) {
    return true;
  }
  // Unique Local Addresses (ULA) fc00::/7
  if ((g0 & 0xfe00) === 0xfc00) {
    return true;
  }
  // Link-Local fe80::/10
  if ((g0 & 0xffc0) === 0xfe80) {
    return true;
  }
  // Deprecated Site-Local fec0::/10
  if ((g0 & 0xffc0) === 0xfec0) {
    return true;
  }
  // Multicast ff00::/8
  if ((g0 & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

/**
 * Normalizes a hostname, resolves DNS once (all A/AAAA records), verifies EVERY
 * returned address is public (anti-DNS-rebinding & anti-SSRF), and returns a pinned IP.
 */
export async function validatePublicHostname(
  hostname: string,
): Promise<{ hostname: string; ip: string; family: 4 | 6 }> {
  const normalized = normalizeDomainInput(hostname);

  const records = await dns.promises.lookup(normalized, { all: true, verbatim: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS lookup returned no addresses for "${normalized}"`);
  }

  // Verify EVERY returned IP before allowing connection to any of them
  for (const record of records) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new SsrfBlockedError(
        `SSRF blocked: "${normalized}" resolved to private/reserved IP ${record.address}`,
      );
    }
  }

  // Prefer IPv4 when both A and AAAA exist for reliable cloud/container routing
  const preferred = records.find((r) => r.family === 4) ?? records[0]!;
  return {
    hostname: normalized,
    ip: preferred.address,
    family: preferred.family === 6 ? 6 : 4,
  };
}
