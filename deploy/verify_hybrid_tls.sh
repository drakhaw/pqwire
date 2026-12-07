#!/usr/bin/env bash
# Check a deployed endpoint negotiates hybrid post-quantum TLS.
#   ./deploy/verify_hybrid_tls.sh api.example.com [443] [path/to/openssl>=3.5]
# Exit code 0 = all checks passed.
set -uo pipefail

HOST=${1:?usage: $0 host [port] [openssl]}
PORT=${2:-443}
OSSL=${3:-$(command -v /opt/nginx-pq/bin/openssl || command -v openssl)}
fail=0

ver=$("$OSSL" version | awk '{print $2}')
case "$ver" in 3.[5-9]*|[4-9].*) ;; *) echo "FAIL openssl $ver at $OSSL is too old for ML-KEM; pass a 3.5+ binary"; exit 2;; esac

probe() { echo | timeout 10 "$OSSL" s_client -connect "$HOST:$PORT" -servername "$HOST" "$@" 2>&1; }

out=$(probe -groups X25519MLKEM768)
if grep -q "Negotiated TLS1.3 group: X25519MLKEM768" <<<"$out"; then
  echo "PASS hybrid group X25519MLKEM768 negotiated"
else
  echo "FAIL hybrid group not negotiated:"; grep -iE "group|temp key|error|alert" <<<"$out" | head -3; fail=1
fi

out=$(probe)
grep -q "Negotiated TLS1.3 group: X25519MLKEM768" <<<"$out" \
  && echo "PASS default client handshake picks the hybrid group" \
  || { echo "FAIL default handshake did not pick hybrid"; fail=1; }

out=$(probe -groups X25519)
grep -qE "Peer Temp Key: X25519|group: X25519$" <<<"$out" \
  && echo "INFO classical X25519 fallback is enabled (remove it from ssl_ecdh_curve to enforce PQ)" \
  || echo "INFO classical-only clients are refused (PQ enforced)"

out=$(probe -tls1_2)
grep -qiE "alert protocol version|no protocols available|wrong version" <<<"$out" \
  && echo "PASS TLS 1.2 refused" || { echo "FAIL TLS 1.2 accepted"; fail=1; }

code=$(curl -s -o /dev/null -w '%{http_code}' "https://$HOST:$PORT/pqc/keys" || true)
[ "$code" = "200" ] && echo "PASS /pqc/keys reachable through the proxy" || echo "WARN /pqc/keys returned $code"

exit $fail
