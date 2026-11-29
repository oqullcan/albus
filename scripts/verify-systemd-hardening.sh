#!/usr/bin/env bash
# Verifies each systemd hardening directive one at a time by disabling it in a
# temporary drop-in and checking that the service still starts cleanly.
# WARNING: this script stops/starts albus and briefly changes DNS/firewall
# state. Run it with root privileges on a machine where you can restore
# connectivity. It calls `albus cleanup` on exit via a trap.
set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root: sudo bash ./scripts/verify-systemd-hardening.sh" >&2
  exit 1
fi

UNIT=/etc/systemd/system/albus.service
DROPIN_DIR=/etc/systemd/system/albus.service.d
ALBUS_BIN=/usr/local/bin/albus
if [ ! -f "$UNIT" ]; then
  echo "ERROR: $UNIT is missing; install the service first" >&2
  exit 1
fi

echo "WARNING: this test will restart albus several times and can briefly drop DNS/firewall protection."

cleanup() {
  rm -f "$DROPIN_DIR"/99-verify-*.conf
  rmdir "$DROPIN_DIR" 2>/dev/null || true
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl stop albus.service >/dev/null 2>&1 || true
  if [ -x "$ALBUS_BIN" ]; then
    "$ALBUS_BIN" cleanup >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

mkdir -p "$DROPIN_DIR"
printf '%-28s %-10s %s\n' "DIRECTIVE" "STATUS" "DETAIL"
printf '%-28s %-10s %s\n' "---------" "------" "------"

for key in \
  ProtectKernelTunables \
  ProtectKernelModules \
  ProtectControlGroups \
  RestrictAddressFamilies \
  RestrictNamespaces \
  LockPersonality \
  SystemCallFilter \
  SystemCallErrorNumber
do
  dropin="$DROPIN_DIR/99-verify-$key.conf"
  printf '[Service]\n%s=\n' "$key" > "$dropin"
  systemctl daemon-reload
  systemctl stop albus.service >/dev/null 2>&1 || true
  systemctl start albus.service >/dev/null 2>&1 || true
  sleep 10

  active=$(systemctl is-active albus.service 2>/dev/null || true)
  journal=$(journalctl -u albus --since '-15 sec' --no-pager 2>/dev/null || true)
  detail=""
  if printf '%s\n' "$journal" | grep -Eq 'signal=SYS|status=31|EPERM|Operation not permitted'; then
    status=FAIL
    detail="denial signal in journal"
  elif [ "$active" != "active" ]; then
    status=FAIL
    detail="service not active ($active)"
  else
    status=PASS
    detail="starts and stays active"
  fi
  printf '%-28s %-10s %s\n' "$key" "$status" "$detail"

  rm -f "$dropin"
  systemctl daemon-reload
  systemctl stop albus.service >/dev/null 2>&1 || true
done

echo "Done. Drop-ins removed and original unit restored."
