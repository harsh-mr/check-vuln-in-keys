# QuantaFeed Real-User Network Test Infrastructure (`infra/nettest`)

> **Zero-VPS default ($0):** You do **not** need this stack for basic live testing.
> When QuantaFeed is served behind Cloudflare (as `quantafeed.com` is), `/network`
> automatically reads same-origin `/cdn-cgi/trace` (extracting only `kex`, `http`, `tls`
> and discarding `ip`, `uag`, `ts` in memory) to verify live `X25519MLKEM768` and
> HTTP/3 (QUIC) at **$0**, and `quantafeed network` defaults to `https://quantafeed.com`.
>
> Deploy this optional Nginx stack only if you also want dedicated probes for an
> oversized **~16 KB certificate flight** (`big-chain`), an isolated PQ-only host, or a
> **>1,232 B signed DNSSEC** zone (`big-dns`).

Configs and setup guide for the 5 optional client-side post-quantum network probe endpoints.
**Configs only — nothing is deployed automatically.** You can host all 5 endpoints on a single
small Linux VPS (e.g. Oracle Cloud Always Free tier or a \$4–\$5/mo Hetzner/DigitalOcean VM)
with TCP 80/443 and UDP 443 open.

> Privacy note: `nginx/nginx.conf` disables `access_log` completely so client IPs and
> User-Agent strings are never written to disk on the probe host.

---

## 1. Required DNS Records

Assume your test zone is `nettest.yourdomain.com` pointing to your VPS IPv4 (`203.0.113.10`)
and optional IPv6 (`2001:db8::10`):

| Hostname | Record Type | Value | Purpose |
| --- | --- | --- | --- |
| `pq-only.nettest.yourdomain.com` | `A` / `AAAA` | VPS IP | `VITE_NETTEST_PQ_ONLY` (X25519MLKEM768 only) |
| `control.nettest.yourdomain.com` | `A` / `AAAA` | VPS IP | `VITE_NETTEST_CONTROL` (classical curves only) |
| `big-chain.nettest.yourdomain.com` | `A` / `AAAA` | VPS IP | `VITE_NETTEST_BIG_CHAIN` (~16 KB server flight) |
| `h3.nettest.yourdomain.com` | `A` / `AAAA` + `HTTPS` | VPS IP + `1 . alpn="h3,h2"` | `VITE_NETTEST_H3` (HTTP/3 QUIC on UDP/443) |
| `big-dns.nettest.yourdomain.com` | `A` / `AAAA` + signed `TXT` (see §3) | VPS IP + >1,232 B signed DNS | `VITE_NETTEST_BIG_DNS` (>1,232 B signed DNS) |

Publishing an `HTTPS` (SVCB type 65) DNS record with `alpn="h3,h2"` on `h3.nettest.yourdomain.com`
lets browsers attempt QUIC/HTTP/3 on the very first request instead of waiting for an `Alt-Svc` upgrade.

---

## 2. Let's Encrypt Certificates & `BIG_CHAIN` Generation

1. Replace `*.nettest.example.com` inside `nginx/conf.d/*.conf` with your real hostnames.
2. Issue certificates via Certbot (HTTP-01 webroot or DNS-01):

```bash
mkdir -p ./webroot ./certs

for host in \
  pq-only.nettest.yourdomain.com \
  control.nettest.yourdomain.com \
  big-chain.nettest.yourdomain.com \
  h3.nettest.yourdomain.com; do
  sudo certbot certonly --standalone -d "$host" --key-type ecdsa --elliptic-curve secp384r1
done

# Optional: include big-dns.nettest.yourdomain.com as a SAN on h3.nettest.yourdomain.com:
sudo certbot certonly --standalone \
  -d h3.nettest.yourdomain.com \
  -d big-dns.nettest.yourdomain.com \
  --key-type ecdsa --elliptic-curve secp384r1
```

3. Build the ~16 KB `BIG_CHAIN` certificate bundle:

```bash
chmod +x ./scripts/generate-big-chain.sh
./scripts/generate-big-chain.sh \
  /etc/letsencrypt/live/big-chain.nettest.yourdomain.com/fullchain.pem \
  ./certs/big-chain.fullchain.pem
```

4. Start Nginx (OpenSSL 3.5+ verified at Docker build time):

```bash
docker compose up -d --build
```

5. Smoke-test from your shell:

```bash
# Confirm PQ-only accepts X25519MLKEM768 and rejects classical X25519:
openssl s_client -connect pq-only.nettest.yourdomain.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null
openssl s_client -connect pq-only.nettest.yourdomain.com:443 -tls1_3 -groups X25519 </dev/null # expect handshake failure

# Confirm control accepts classical X25519 and does not pick ML-KEM:
openssl s_client -connect control.nettest.yourdomain.com:443 -tls1_3 -groups X25519MLKEM768:X25519 </dev/null

# Confirm HTTP/3 over QUIC:
curl --http3-only -i https://h3.nettest.yourdomain.com/probe.json
```

---

## 3. Building the `BIG_DNS` Zone (>1,232-Byte Signed DNS Answer)

Post-quantum DNSSEC signing (ML-DSA / SLH-DSA, provisional IETF DNSOP draft **algorithm 18** /
`draft-ietf-dnsop-must-not-sha1` / `draft-ietf-dnsop-pqc-dnssec`) is still an IETF draft and is
not yet validated by standard recursive resolvers (1.1.1.1, 8.8.8.8, ISP resolvers).

**Recommended production-compatible fallback (works with all validating resolvers today):**

1. Delegate a dedicated subdomain zone (e.g. `big-dns-zone.yourdomain.com`) to a DNSSEC-capable
   authoritative server (BIND 9, Knot DNS, or PowerDNS) signed with **RSA-4096** (`RSASHA256` alg 8
   or `RSASHA512` alg 10) for both KSK and ZSK — two RSA-4096 keys + RRSIGs already exceed 1,232 B.
2. Publish `big-dns.big-dns-zone.yourdomain.com` with:
   - An `A` / `AAAA` record pointing to your `h3.conf` Nginx listener, AND
   - A signed `TXT` record padded past 1,232 bytes (multiple <=255-byte quoted strings, e.g.
     6 × 220-byte chunks ≈ 1,320 bytes + 512-byte RSA-4096 RRSIG ≈ 1,900 bytes total wire size),
     and/or a signed `A` RRset with multiple RRSIGs / additional records pushing the DNSSEC-validated
     UDP response above 1,232 bytes (forcing EDNS0 truncation `TC=1` and TCP/53 fallback).
3. Ensure **TCP port 53** is open on your authoritative nameserver and verify with `dig`:

```bash
# Confirm wire response exceeds 1,232 bytes and falls back cleanly over TCP/53:
dig +dnssec +bufsize=1232 big-dns.big-dns-zone.yourdomain.com TXT
dig +dnssec +tcp big-dns.big-dns-zone.yourdomain.com TXT
```

4. When testing with `scripts/ripe-atlas-dns-size.ts`, point `--zone` to that RSA-4096-signed
   record (`big-dns.big-dns-zone.yourdomain.com`) to measure worldwide truncation and TCP/53 fallback
   at EDNS sizes `512`, `1232`, and `4096`.

---

## 4. Environment Variables

### Frontend (`apps/web` — set at Vite build time, all optional)

```bash
VITE_NETTEST_PQ_ONLY=https://pq-only.nettest.yourdomain.com
VITE_NETTEST_CONTROL=https://control.nettest.yourdomain.com
VITE_NETTEST_BIG_CHAIN=https://big-chain.nettest.yourdomain.com
VITE_NETTEST_H3=https://h3.nettest.yourdomain.com
VITE_NETTEST_BIG_DNS=https://big-dns.big-dns-zone.yourdomain.com
```

### Server (`apps/server` — optional persistent snapshot path)

```bash
# Optional: persist anonymous k-anonymized counts periodically as JSON
NETTEST_STORE_PATH=/var/data/quantafeed-nettest-counts.json
# Number of trusted reverse proxies in front of apps/server (e.g. 1 on Render/Cloudflare)
TRUST_PROXY_HOPS=1
```

### CLI (`quantafeed network`)

```bash
QUANTAFEED_NETTEST_PQ_ONLY=https://pq-only.nettest.yourdomain.com
QUANTAFEED_NETTEST_CONTROL=https://control.nettest.yourdomain.com
QUANTAFEED_NETTEST_BIG_CHAIN=https://big-chain.nettest.yourdomain.com
QUANTAFEED_NETTEST_H3=https://h3.nettest.yourdomain.com
QUANTAFEED_NETTEST_BIG_DNS=https://big-dns.big-dns-zone.yourdomain.com
```
