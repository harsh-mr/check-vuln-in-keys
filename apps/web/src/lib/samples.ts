export const PRIVATE_KEY_RE = /-----BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY-----/i;

export interface PresetItem {
  label: string;
  value: string;
  kind: 'demo_acme' | 'domain' | 'github_user' | 'paste';
  highlighted?: boolean;
  hint?: string;
}

export const CONTRAST_PRESETS: PresetItem[] = [
  { label: 'cloudflare.com', value: 'cloudflare.com', kind: 'domain' },
  { label: 'stripe.com', value: 'stripe.com', kind: 'domain' },
  { label: 'incometax.gov.in', value: 'incometax.gov.in', kind: 'domain' },
  { label: 'uidai.gov.in', value: 'uidai.gov.in', kind: 'domain' },
  { label: 'github.com', value: 'github.com', kind: 'domain' },
  { label: '@torvalds', value: '@torvalds', kind: 'github_user' },
  {
    label: 'Offline Sample',
    value: 'acme.example',
    kind: 'demo_acme',
    hint: 'Pre-baked offline example showing website + SaaS + laptop/repo combined',
  },
];

/**
 * Synthesized, non-secret ES256 JWT (header: {"alg":"ES256","typ":"JWT","kid":"auth-key-2026-p256"},
 * payload: {"sub":"demo-user","iss":"auth.acme.io","exp":1798761600} — encoded as-is in the token below).
 */
export const SAMPLE_JWT_ES256 =
  'eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImF1dGgta2V5LTIwMjYtcDI1NiJ9.' +
  'eyJzdWIiOiJkZW1vLXVzZXIiLCJpc3MiOiJhdXRoLmFjbWUuaW8iLCJleHAiOjE3OTg3NjE2MDB9.' +
  'MEUCIQDa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0uIgV1w2x3y4z5A6B7C8D9E0F1G2H3I4J5K6L7M8N9O0';

/**
 * Sample WireGuard configuration with placeholder key and missing PresharedKey on [Peer].
 */
export const SAMPLE_WG_CONF = `[Interface]
Address = 10.66.0.2/32
PrivateKey = <REDACTED_LOCAL_ONLY>
DNS = 1.1.1.1

[Peer]
# Corporate VPN gateway — missing PresharedKey (Curve25519-only handshake)
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = vpn.acme.example:51820
AllowedIPs = 10.66.0.0/24`;

export const SAMPLE_PASTES: PresetItem[] = [
  {
    label: 'Sample JWT ES256',
    value: SAMPLE_JWT_ES256,
    kind: 'paste',
  },
  {
    label: 'Sample wg0.conf',
    value: SAMPLE_WG_CONF,
    kind: 'paste',
  },
];
