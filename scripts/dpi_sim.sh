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
CERT_DIR=$(mktemp -d)
PCAP=/tmp/albus-dpi-server.pcap
ENGINE_PID=""
MIDDLEBOX_PID=""
SERVER_PID=""
TCPDUMP_PID=""
CLI_DUMP_PID=""

cleanup() {
  [ -n "$CLI_DUMP_PID" ] && kill "$CLI_DUMP_PID" 2>/dev/null || true
  [ -n "$ENGINE_PID" ] && kill "$ENGINE_PID" 2>/dev/null || true
  [ -n "$MIDDLEBOX_PID" ] && kill "$MIDDLEBOX_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  [ -n "$TCPDUMP_PID" ] && kill "$TCPDUMP_PID" 2>/dev/null || true
  "$BIN" cleanup >/dev/null 2>&1 || true
  ip link del cli-r1 2>/dev/null || true
  for ns in "$R1" "$R2" "$S"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -rf "$CERT_DIR" "$PCAP" /tmp/albus-dpi-cli-side.pcap /tmp/albus-dpi-middlebox.log /tmp/albus-dpi-engine.log
}
trap cleanup EXIT

command -v ip >/dev/null || { echo "iproute2 missing"; exit 2; }
command -v iptables >/dev/null || { echo "iptables missing"; exit 2; }
command -v openssl >/dev/null || { echo "openssl missing"; exit 2; }
command -v tcpdump >/dev/null || { echo "tcpdump missing"; exit 2; }
command -v python3 >/dev/null || { echo "python3 missing"; exit 2; }
python3 -c 'from netfilterqueue import NetfilterQueue; import scapy.all' 2>&1 || {
  echo "MISSING_DEPENDENCY: python import failed (see line above)"
  exit 2
}
[ -x "$BIN" ] || { echo "build target/release/albus first"; exit 2; }

# The client and the engine both live in the root netns: sock_ops attaches to
# the root cgroup there, and the raw decoy and the real ClientHello then share
# the same interface and 4-tuple at r1.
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
# Conntrack would treat the injected decoy and the real ClientHello (same tuple
# and sequence) as one flow and stall the connection; NFQUEUE does not need it.
for ns in "$R1" "$R2"; do
  ip netns exec "$ns" iptables -t raw -I PREROUTING -p tcp --dport 443 -j NOTRACK
  ip netns exec "$ns" iptables -t raw -I PREROUTING -p tcp --sport 443 -j NOTRACK
done
ip netns exec "$R1" iptables -I FORWARD -p tcp --dport 443 -j NFQUEUE --queue-num 0 || {
  echo "NFQUEUE_FAILED kernel=$(uname -r)"; exit 3
}
ip netns exec "$R1" python3 "$ROOT/scripts/dpi_middlebox.py" --queue 0 >/tmp/albus-dpi-middlebox.log 2>&1 &
MIDDLEBOX_PID=$!
sleep 2
cat /tmp/albus-dpi-middlebox.log

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=albus-dpi-sim' -keyout "$CERT_DIR/key.pem" -out "$CERT_DIR/cert.pem" >/dev/null 2>&1
ip netns exec "$S" openssl s_server -accept 443 \
  -cert "$CERT_DIR/cert.pem" -key "$CERT_DIR/key.pem" -quiet >/tmp/albus-dpi-server.log 2>&1 &
SERVER_PID=$!
sleep 2

probe() {
  local name=$1
  timeout 12s openssl s_client \
    -connect 10.10.3.2:443 -servername "$name" -brief </dev/null 2>&1
}

show_middlebox_log() {
  echo "--- middlebox log ---"
  tail -n 20 /tmp/albus-dpi-middlebox.log 2>/dev/null || true
  echo "--- end middlebox log ---"
}

start_capture() {
  ip netns exec "$S" tcpdump -nn -A -s 0 -w "$PCAP" tcp port 443 >/dev/null 2>&1 &
  TCPDUMP_PID=$!
}

decoy_reached_server() {
  [ -f "$PCAP" ] || return 1
  ip netns exec "$S" tcpdump -nn -A -r "$PCAP" 2>/dev/null | grep -Eq \
    'www\.google\.com|cloudflare\.com|www\.microsoft\.com|aws\.amazon\.com|apple\.com'
}

echo "=== CONTROL: allowed.example without albus (expect success) ==="
out=$(probe allowed.example); rc=$?; printf '%s\n' "$out"
if [ "$rc" -ne 0 ]; then echo "CONTROL_FAIL: middlebox blocks everything"; exit 4; fi
echo "CONTROL_PASS"

echo "=== STAGE A: blocked.example without albus (expect RST) ==="
out=$(probe blocked.example); rc=$?; printf '%s\n' "$out"
if [ "$rc" -eq 0 ] || ! printf '%s\n' "$out" | grep -Eq 'errno=104|ECONNRESET|Connection reset by peer'; then
  echo "STAGE_A_FAIL: RST not proven (rc=$rc)"; exit 5
fi
echo "STAGE_A_PASS"

echo "=== STAGE B: blocked.example with albus (expect success) ==="
"$BIN" run --ports 443 --doh false --fake-ttl 2 --auto-ttl false --mss 1460 --verbose true >/tmp/albus-dpi-engine.log 2>&1 &
ENGINE_PID=$!
sleep 5
start_capture
echo "--- root route: $(ip route get 10.10.3.2 2>&1) ---"
echo "--- root iptables OUTPUT/FORWARD ---"; iptables -S OUTPUT 2>/dev/null; iptables -S FORWARD 2>/dev/null
tcpdump -nn -A -s 0 -w /tmp/albus-dpi-cli-side.pcap -i cli-r1 tcp port 443 >/dev/null 2>&1 &
CLI_DUMP_PID=$!
out=$(probe blocked.example); rc=$?; printf '%s\n' "$out"; echo "STAGE_B probe rc=$rc"; show_middlebox_log
[ -n "$CLI_DUMP_PID" ] && kill "$CLI_DUMP_PID" 2>/dev/null || true
echo "--- cli-r1 packets ---"; tcpdump -nn -r /tmp/albus-dpi-cli-side.pcap 2>/dev/null | tail -n 30 || true
echo "--- end cli-r1 ---"
[ -n "$TCPDUMP_PID" ] && kill "$TCPDUMP_PID" 2>/dev/null || true
TCPDUMP_PID=""
if decoy_reached_server; then
  echo "STAGE_B_FAIL: decoy ClientHello reached the server (bad TTL)"; exit 6
fi
if [ "$rc" -ne 0 ]; then
  echo "STAGE_B_FAIL: client did not complete the handshake"; cat /tmp/albus-dpi-engine.log; exit 7
fi
echo "STAGE_B_PASS: real ClientHello reached server, decoy did not"

echo "=== STAGE C (informational): stateless iptables string rule ==="
ip netns exec "$R1" iptables -I FORWARD -p tcp --dport 443 \
  -m string --string 'blocked.example' --algo bm -j REJECT --reject-with tcp-reset
out=$(probe blocked.example); rc=$?
echo "STAGE_C stateless_rule rc=$rc $(printf '%s' "$out" | tail -1)"
ip netns exec "$R1" iptables -D FORWARD -p tcp --dport 443 \
  -m string --string 'blocked.example' --algo bm -j REJECT --reject-with tcp-reset
echo "ALL STAGES PASSED"
