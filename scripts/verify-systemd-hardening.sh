#!/usr/bin/env bash
# Find which systemd hardening directive breaks albus.service. This script is
# DESTRUCTIVE to service state: it stops/starts albus and temporarily lowers
# protections. Run it only on a machine where you can restore connectivity.
set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root: sudo bash ./scripts/verify-systemd-hardening.sh" >&2
  exit 1
fi

UNIT=albus.service
DROPIN_DIR=/etc/systemd/system/albus.service.d
ALBUS_BIN=/usr/local/bin/albus
DIRECTIVES=(
  ProtectKernelTunables
  ProtectKernelModules
  ProtectControlGroups
  RestrictAddressFamilies
  RestrictNamespaces
  LockPersonality
  SystemCallFilter
  SystemCallErrorNumber
)

echo "WARNING: this script restarts albus several times and can briefly drop DNS/firewall protection."

cleanup() {
  rm -f "$DROPIN_DIR"/99-verify-*.conf
  rmdir "$DROPIN_DIR" 2>/dev/null || true
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl stop "$UNIT" >/dev/null 2>&1 || true
  if [ -x "$ALBUS_BIN" ]; then
    "$ALBUS_BIN" cleanup >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

mkdir -p "$DROPIN_DIR"

# Starts the unit once and inspects ONLY this invocation's journal.
# Prints one of: PASS, FAIL, WARN (warnings only), and sets RESULT.
run_once() {
  RESULT=PASS
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl stop "$UNIT" >/dev/null 2>&1 || true
  systemctl start "$UNIT" >/dev/null 2>&1 || true
  local invocation
  invocation=$(systemctl show -p InvocationID --value "$UNIT")
  sleep 10
  local active exec_status unit_result journal
  active=$(systemctl is-active "$UNIT" 2>/dev/null || true)
  exec_status=$(systemctl show -p ExecMainStatus --value "$UNIT" 2>/dev/null || true)
  unit_result=$(systemctl show -p Result --value "$UNIT" 2>/dev/null || true)
  journal=$(journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager 2>/dev/null || true)

  if [ "$active" != "active" ] || printf '%s' "$exec_status" | grep -Eq '^[1-9][0-9]*$' ||
    printf '%s' "$unit_result" | grep -Eq 'signal|exit-code|failed'; then
    RESULT=FAIL
  fi
  if printf '%s\n' "$journal" | grep -Eq 'signal=SYS|status=31|code=killed'; then
    RESULT=FAIL
  fi
  if [ "$RESULT" = "PASS" ] && printf '%s\n' "$journal" | grep -Eq 'EPERM|Operation not permitted'; then
    RESULT=WARN
  fi
  echo "active=$active exec=$exec_status result=$unit_result journal=$RESULT"
}

disable_directive() {
  local key=$1
  printf '[Service]\n%s=\n' "$key" > "$DROPIN_DIR/99-verify-$key.conf"
}

clear_dropins() {
  rm -f "$DROPIN_DIR"/99-verify-*.conf
}

echo "=== BASELINE: full unit, no drop-ins ==="
clear_dropins
run_once
echo "BASELINE $RESULT"
if [ "$RESULT" = "PASS" ]; then
  echo "BASELINE PASS: all directives work together; no further testing needed"
  exit 0
fi

echo "=== BASELINE failed: testing directives one at a time ==="
suspects=()
for key in "${DIRECTIVES[@]}"; do
  clear_dropins
  disable_directive "$key"
  run_once
  if [ "$RESULT" = "PASS" ] || [ "$RESULT" = "WARN" ]; then
    suspects+=("$key")
    echo "SUSPECT: $key removal changed FAIL to $RESULT"
  else
    echo "OK: $key alone is not the cause ($RESULT)"
  fi
done

if [ ${#suspects[@]} -gt 0 ]; then
  echo "SUSPECTS: ${suspects[*]}"
  exit 0
fi

echo "=== No single directive fixed it; trying cumulative disable ==="
clear_dropins
cumulative=()
for key in "${DIRECTIVES[@]}"; do
  disable_directive "$key"
  cumulative+=("$key")
  run_once
  if [ "$RESULT" = "PASS" ] || [ "$RESULT" = "WARN" ]; then
    echo "CUMULATIVE SUSPECTS: ${cumulative[*]} ($RESULT)"
    exit 0
  fi
done
echo "UNRESOLVED: multiple directives interact, or the failure is outside hardening"
