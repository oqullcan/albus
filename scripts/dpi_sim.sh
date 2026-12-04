#!/usr/bin/env bash
# DPI evasion simulation: client (root netns) -- r1(DPI) -- r2 -- TLS server.
# r1 classifies a TCP flow on its first payload packet; the injected decoy has a
# short TTL and is seen by r1 but dies at r2, while the real ClientHello reaches
# the server. NOT executed by the developer (network/firewall risk).
set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root: sudo bash ./scripts/dpi_sim.sh" >&2
  exit 1
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/target/release/albus"
R1=albus_sim_r1
R2=albus_sim_r2
S=albus_sim_server
SERVER_LOG=/tmp/albus-dpi-server.log
MIDDLEBOX_LOG=/tmp/albus-dpi-middlebox.log
ENGINE_LOG=/tmp/albus-dpi-engine.log
CERT_DIR=$(mktemp -d)
DECOY_SNIS=(www.google.com cloudflare.com www.microsoft.com aws.amazon.com apple.com)
ENGINE_PID=""
MIDDLEBOX_PID=""
SERVER_PID=""

cleanup() {
  [ -n "$ENGINE_PID" ] && kill "$ENGINE_PID" 2>/dev/null || true
  [ -n "$MIDDLEBOX_PID" ] && kill "$MIDDLEBOX_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  "$BIN" cleanup >/dev/null 2>&1 || true
  ip link del cli-r1 2>/dev/null || true
  for ns in "$R1" "$R2" "$S"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -rf "$CERT_DIR"
  rm -f "$SERVER_LOG" "$MIDDLEBOX_LOG" "$ENGINE_LOG"
}
trap cleanup EXIT

command -v ip >/dev/null || { echo "iproute2 missing"; exit 2; }
command -v iptables >/dev/null || { echo "iptables missing"; exit 2; }
command -v openssl >/dev/null || { echo "openssl missing"; exit 2; }
command -v python3 >/dev/null || { echo "python3 missing"; exit 2; }
python3 -c 'from netfilterqueue import NetfilterQueue; import scapy.all' 2>&1 || {
  echo "MISSING_DEPENDENCY: python import failed (see line above)"
  exit 2
}
[ -x "$BIN" ] || { echo "build target/release/albus first"; exit 2; }

# The client and engine share the root netns so BPF sock_ops attaches to the
# root cgroup and the raw decoy and real ClientHello share one interface/tuple.
for ns in "$R1" "$R2" "$S"; do ip netns add "$ns"; done
for ns in "$R1" "$R2" "$S"; do ip -n "$ns" link set lo up; done
ip link add cli-r1 type veth peer name r1-cli
ip link add r1-r2 type veth peer name r2-r1
ip link add r2-s type veth peer name s-r2
ip link set r1-cli netns "$R1"
ip link set r1-r2 netns "$R1"; ip link set r2-r1 netns "$R2"
ip link set r2-s netns "$R2"; ip link set s-r2 netns "$S"
ip addr add 10.10.1.1/24 dev cli-r1; ip link set cli-r1 up
ip -n "$R1" addr add 10.10.1.2/24 dev r1-cli; ip -n "$R1" link set r1-cli up
ip -n "$R1" addr add 10.10.2.1/24 dev r1-r2; ip -n "$R1" link set r1-r2 up
ip -n "$R2" addr add 10.10.2.2/24 dev r2-r1; ip -n "$R2" link set r2-r1 up
ip -n "$R2" addr add 10.10.3.1/24 dev r2-s; ip -n "$R2" link set r2-s up
ip -n "$S" addr add 10.10.3.2/24 dev s-r2; ip -n "$S" link set s-r2 up
for ns in "$R1" "$R2"; do ip netns exec "$ns" sysctl -w net.ipv4.ip_forward=1 >/dev/null; done
ip route add 10.10.3.0/24 via 10.10.1.2
ip -n "$R1" route add 10.10.3.0/24 via 10.10.2.2
ip -n "$R2" route add 10.10.1.0/24 via 10.10.2.1
ip -n "$S" route add default via 10.10.3.1

modprobe nfnetlink_queue 2>/dev/null || true
# Conntrack would treat the decoy and the real ClientHello as one flow; the
# middlebox classifies in FORWARD and does not need conntrack.
for ns in "$R1" "$R2"; do
  ip netns exec "$ns" iptables -t raw -I PREROUTING -p tcp --dport 443 -j NOTRACK
  ip netns exec "$ns" iptables -t raw -I PREROUTING -p tcp --sport 443 -j NOTRACK
done
ip netns exec "$R1" iptables -I FORWARD -p tcp --dport 443 -j NFQUEUE --queue-num 0 || {
  echo "NFQUEUE_FAILED kernel=$(uname -r)"; exit 3
}
ip netns exec "$R1" python3 "$ROOT/scripts/dpi_middlebox.py" --queue 0 >"$MIDDLEBOX_LOG" 2>&1 &
MIDDLEBOX_PID=$!
sleep 2
cat "$MIDDLEBOX_LOG"

# A real TLS server: -msg dumps the ClientHello as hex, which is decoded by
# server_saw below. tcpdump captures come back empty on hosted runners.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=albus-dpi-sim' -keyout "$CERT_DIR/key.pem" -out "$CERT_DIR/cert.pem" >/dev/null 2>&1
ip netns exec "$S" openssl s_server -accept 443 \
  -cert "$CERT_DIR/cert.pem" -key "$CERT_DIR/key.pem" -msg -www >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
sleep 2
cat "$SERVER_LOG"

probe() {
  timeout 6s openssl s_client \
    -connect 10.10.3.2:443 -servername "$1" -brief </dev/null 2>&1
}

# The SNI appears as hex bytes in the -msg ClientHello dump.
server_saw() {
  local hex
  hex=$(printf '%s' "$1" | od -An -tx1 | tr -d ' \n')
  tr -d ' \n' <"$SERVER_LOG" | grep -Fq "$hex"
}
tls_completed() {
  printf '%s\n' "$1" | grep -Eq 'CONNECTION ESTABLISHED|Ciphersuite'
}
any_decoy_at_server() {
  local sni
  for sni in "${DECOY_SNIS[@]}"; do server_saw "$sni" && return 0; done
  return 1
}
show_middlebox_log() {
  echo "--- middlebox log ---"; tail -n 20 "$MIDDLEBOX_LOG"; echo "--- end ---"
}

echo "=== CONTROL: allowed.example without albus (expect server to see it) ==="
out=$(probe allowed.example); printf '%s\n' "$out"
tls_completed "$out" || { echo "CONTROL_FAIL: TLS did not complete"; exit 4; }
server_saw allowed.example || { echo "CONTROL_FAIL: allowed SNI never reached server"; exit 4; }
echo "CONTROL_PASS: TLS completed, server saw allowed.example"

echo "=== STAGE A: blocked.example without albus (expect RST, no server delivery) ==="
out=$(probe blocked.example); printf '%s\n' "$out"
if ! printf '%s\n' "$out" | grep -Eq 'errno=104|ECONNRESET|Connection reset by peer'; then
  echo "STAGE_A_FAIL: RST not proven"; exit 5
fi
if tls_completed "$out"; then
  echo "STAGE_A_FAIL: TLS completed despite DPI reset"; exit 5
fi
if server_saw blocked.example; then
  echo "STAGE_A_FAIL: blocked SNI reached server despite RST"; exit 5
fi
echo "STAGE_A_PASS: RST, no TLS, server did not see blocked.example"

echo "=== STAGE B: blocked.example with albus (expect real SNI at server, decoy dropped) ==="
"$BIN" run --ports 443 --doh false --fake-ttl 2 --auto-ttl false --mss 1460 --verbose true >"$ENGINE_LOG" 2>&1 &
ENGINE_PID=$!
sleep 5
before=$(wc -l <"$MIDDLEBOX_LOG")
out=$(probe blocked.example); printf '%s\n' "$out"
echo "--- middlebox decisions during Stage B ---"
tail -n "+$((before + 1))" "$MIDDLEBOX_LOG"
decoy_seen=false
for sni in "${DECOY_SNIS[@]}"; do
  if tail -n "+$((before + 1))" "$MIDDLEBOX_LOG" | grep -Fq "$sni"; then decoy_seen=true; break; fi
done
if [ "$decoy_seen" != true ]; then
  echo "STAGE_B_FAIL: no benign decoy was classified by r1"; cat "$ENGINE_LOG"; exit 6
fi
if any_decoy_at_server; then
  echo "STAGE_B_FAIL: decoy ClientHello reached the server (bad TTL)"; exit 7
fi
if ! server_saw blocked.example; then
  echo "STAGE_B_FAIL: real ClientHello did not reach the server"
  echo "--- engine log ---"; cat "$ENGINE_LOG"
  echo "--- server -msg log ---"; tail -n 40 "$SERVER_LOG"
  echo "--- middlebox log ---"; cat "$MIDDLEBOX_LOG"
  exit 8
fi
if ! tls_completed "$out"; then
  echo "STAGE_B_FAIL: TLS did not complete despite real SNI reaching server"
  echo "--- engine log ---"; cat "$ENGINE_LOG"
  echo "--- client output above; middlebox decisions above ---"
  exit 11
fi
if tail -n "+$((before + 1))" "$MIDDLEBOX_LOG" | grep -q 'RESET flow'; then
  echo "STAGE_B_FAIL: real flow was reset at r1"; exit 9
fi
if printf '%s\n' "$out" | grep -Eq 'errno=104|ECONNRESET|Connection reset by peer'; then
  echo "STAGE_B_FAIL: client saw a reset"; exit 10
fi
echo "STAGE_B_PASS: TLS completed, server saw blocked.example, decoy suppressed"

echo "=== STAGE C (informational): stateless iptables string rule ==="
ip netns exec "$R1" iptables -I FORWARD -p tcp --dport 443 \
  -m string --string 'blocked.example' --algo bm -j REJECT --reject-with tcp-reset
out=$(probe blocked.example); rc=$?
echo "STAGE_C stateless_rule rc=$rc $(printf '%s' "$out" | tail -1)"
ip netns exec "$R1" iptables -D FORWARD -p tcp --dport 443 \
  -m string --string 'blocked.example' --algo bm -j REJECT --reject-with tcp-reset
echo "ALL STAGES PASSED"
