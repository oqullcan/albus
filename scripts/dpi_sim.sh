#!/usr/bin/env bash
# Minimal DPI-evasion simulator: client -- middlebox -- TLS server in three
# network namespaces. The middlebox resets TCP segments whose payload contains
# "blocked.example" (a plaintext TLS SNI). Stage A must fail; with albus running
# in the client namespace, Stage B must succeed.
set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root: sudo ./scripts/dpi_sim.sh" >&2
  exit 1
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/target/release/albus"
C=albus_dpi_client
M=albus_dpi_middle
S=albus_dpi_server
CERT_DIR=$(mktemp -d)
ENGINE_PID=""
SERVER_PID=""

cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  [ -n "$ENGINE_PID" ] && kill "$ENGINE_PID" 2>/dev/null || true
  "$BIN" cleanup >/dev/null 2>&1 || true
  for ns in "$C" "$M" "$S"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$CERT_DIR"
}
trap cleanup EXIT

command -v ip >/dev/null || { echo "iproute2 missing"; exit 2; }
command -v iptables >/dev/null || { echo "iptables missing"; exit 2; }
command -v openssl >/dev/null || { echo "openssl missing"; exit 2; }
[ -x "$BIN" ] || { echo "build target/release/albus first"; exit 2; }

for ns in "$C" "$M" "$S"; do ip netns add "$ns"; done
ip -n "$C" link set lo up
ip -n "$M" link set lo up
ip -n "$S" link set lo up
ip link add c-m type veth peer name m-c
ip link add m-s type veth peer name s-m
ip link set c-m netns "$C"
ip link set m-c netns "$M"
ip link set m-s netns "$M"
ip link set s-m netns "$S"
ip -n "$C" addr add 10.10.1.1/24 dev c-m
ip -n "$C" link set c-m up
ip -n "$M" addr add 10.10.1.2/24 dev m-c
ip -n "$M" link set m-c up
ip -n "$M" addr add 10.10.2.2/24 dev m-s
ip -n "$M" link set m-s up
ip -n "$S" addr add 10.10.2.1/24 dev s-m
ip -n "$S" link set s-m up
ip netns exec "$M" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip -n "$C" route add default via 10.10.1.2
ip -n "$S" route add default via 10.10.2.2

# xt_string is required; report the exact failure instead of pretending the
# middlebox was configured.
if ! ip netns exec "$M" iptables -A FORWARD -p tcp --dport 443 \
  -m string --string 'blocked.example' --algo bm \
  -j REJECT --reject-with tcp-reset; then
  echo "MIDDLEBOX_FAILED: iptables string match unavailable on $(uname -r)"
  exit 3
fi

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=albus-dpi-sim' \
  -keyout "$CERT_DIR/key.pem" -out "$CERT_DIR/cert.pem" >/dev/null 2>&1
ip netns exec "$S" openssl s_server -accept 443 \
  -cert "$CERT_DIR/cert.pem" -key "$CERT_DIR/key.pem" -quiet >/tmp/albus-dpi-server.log 2>&1 &
SERVER_PID=$!
sleep 2

client_probe() {
  ip netns exec "$C" timeout 12s openssl s_client \
    -connect 10.10.2.1:443 -servername blocked.example -brief </dev/null 2>&1
}

echo "=== STAGE A: without albus (expect RST) ==="
stage_a=$(client_probe); a_rc=$?
printf '%s\n' "$stage_a"
if [ "$a_rc" -eq 0 ] || ! printf '%s\n' "$stage_a" | grep -Eq 'errno=104|ECONNRESET|Connection reset by peer'; then
  echo "STAGE_A_FAIL: RST was not proven (rc=$a_rc); server/cert/timeout errors are not a valid Stage A"
  exit 4
fi
echo "STAGE_A_PASS: connection reset without albus"

echo "=== STAGE B: with albus (expect success) ==="
# sock_ops attaches to the cgroup, which spans all namespaces; launching the
# engine via `ip netns exec` drops the descriptor needed for BPF_PROG_ATTACH.
"$BIN" run --ports 443 --doh false >/tmp/albus-dpi-engine.log 2>&1 &
ENGINE_PID=$!
sleep 5
stage_b=$(client_probe); b_rc=$?
printf '%s\n' "$stage_b"
if [ "$b_rc" -ne 0 ]; then
  echo "STAGE_B_FAIL: connection still blocked with albus"
  echo "--- engine log ---"
  cat /tmp/albus-dpi-engine.log
  echo "--- middlebox rules ---"
  ip netns exec "$M" iptables -S
  exit 5
fi
echo "STAGE_B_PASS: connection succeeded with albus"
