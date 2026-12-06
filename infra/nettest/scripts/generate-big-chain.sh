#!/usr/bin/env bash
# Generates a ~16 KB TLS 1.3 certificate chain for the BIG_CHAIN test endpoint.
#
# Modes:
#   1. Production browser-trusted mode (recommended):
#      Pass your real Let's Encrypt `fullchain.pem` as $1. The script appends
#      benign, publicly-signed-format RFC 5280 dummy intermediate certificates
#      padded with a non-critical private OID extension until total DER bytes
#      reach ~15.5–16.5 KB. Browsers still validate the real Let's Encrypt chain
#      to the trusted root while receiving the full ~16 KB TLS Certificate flight!
#
#      ./generate-big-chain.sh /etc/letsencrypt/live/big-chain.nettest.example.com/fullchain.pem ./certs/big-chain.fullchain.pem
#
#   2. Local self-signed lab mode (no $1 real fullchain):
#      ./generate-big-chain.sh --self-signed big-chain.local ./certs/big-chain.fullchain.pem ./certs/big-chain.privkey.pem
set -euo pipefail

TARGET_DER_BYTES="${TARGET_DER_BYTES:-16000}"

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl is required." >&2
  exit 1
fi

calc_chain_der_bytes() {
  local pem_file="$1"
  python3 - "$pem_file" <<'PY'
import base64, re, sys
data = open(sys.argv[1], "r", encoding="utf-8").read()
blocks = re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", data, re.S)
total = sum(len(base64.b64decode("".join(b.split()))) for b in blocks)
print(total)
PY
}

generate_padded_dummy_cert() {
  local idx="$1"
  local out_pem="$2"
  local tmp_dir="$3"
  local pad_hex
  # 3,200 bytes of deterministic non-critical padding per dummy certificate
  pad_hex=$(python3 -c "print(('41' * 3200))")

  cat > "$tmp_dir/ext-${idx}.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_pad
prompt = no

[dn]
CN = QuantaFeed BigChain Padding Cert ${idx}
O = QuantaFeed Network Test

[v3_pad]
basicConstraints = CA:FALSE
# Non-critical private-enterprise extension (1.3.6.1.4.1.99999.1) carrying padding
1.3.6.1.4.1.99999.1 = DER:04820c80${pad_hex}
EOF

  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$tmp_dir/dummy-${idx}.key" \
    -out "$out_pem" \
    -days 365 \
    -config "$tmp_dir/ext-${idx}.cnf" >/dev/null 2>&1
}

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

if [ "${1:-}" = "--self-signed" ]; then
  HOST="${2:-big-chain.local}"
  OUT_CHAIN="${3:-./certs/big-chain.fullchain.pem}"
  OUT_KEY="${4:-./certs/big-chain.privkey.pem}"
  mkdir -p "$(dirname "$OUT_CHAIN")" "$(dirname "$OUT_KEY")"

  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
    -keyout "$OUT_KEY" \
    -out "$OUT_CHAIN" \
    -days 90 \
    -subj "/CN=${HOST}" \
    -addext "subjectAltName=DNS:${HOST}" >/dev/null 2>&1
else
  BASE_FULLCHAIN="${1:-}"
  OUT_CHAIN="${2:-./certs/big-chain.fullchain.pem}"
  if [ -z "$BASE_FULLCHAIN" ] || [ ! -f "$BASE_FULLCHAIN" ]; then
    echo "Usage:" >&2
    echo "  $0 <real-fullchain.pem> [output-big-chain.pem]" >&2
    echo "  $0 --self-signed <hostname> <output-big-chain.pem> <output-privkey.pem>" >&2
    exit 1
  fi
  mkdir -p "$(dirname "$OUT_CHAIN")"
  cp "$BASE_FULLCHAIN" "$OUT_CHAIN"
fi

CURRENT_BYTES=$(calc_chain_der_bytes "$OUT_CHAIN")
IDX=1
while [ "$CURRENT_BYTES" -lt "$TARGET_DER_BYTES" ] && [ "$IDX" -le 10 ]; do
  PAD_PEM="$TMP_DIR/pad-${IDX}.pem"
  generate_padded_dummy_cert "$IDX" "$PAD_PEM" "$TMP_DIR"
  cat "$PAD_PEM" >> "$OUT_CHAIN"
  CURRENT_BYTES=$(calc_chain_der_bytes "$OUT_CHAIN")
  IDX=$((IDX + 1))
done

echo "Generated ${OUT_CHAIN}: ${CURRENT_BYTES} DER wire bytes across $((IDX - 1)) padding cert(s) + base chain."
echo "Note: verify browsers accept the padded chain against your target CA chain before enabling in production."
