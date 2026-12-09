#!/bin/sh
# run_ktrace_live.sh — W7 production pledge/unveil attestation on OpenBSD.
# Restarts omnid and omnid_control; performs only read-only omnid operations.
# Trace files stay in a root-only temporary directory and are removed on exit.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT=$(mktemp -d /tmp/omnid-ktrace.XXXXXX) || exit 1
chmod 0700 "$OUT"
FAIL=0
N=0
CURRENT=""

pass() { N=$((N + 1)); echo "PASS ktrace [$N] $1"; }
fail() { N=$((N + 1)); echo "FAIL ktrace [$N] $1"; FAIL=1; }

stop_trace() {
  [ -z "$CURRENT" ] || ktrace -c -f "$OUT/$CURRENT.tr" >/dev/null 2>&1 || true
  CURRENT=""
}
cleanup() {
  stop_trace
  rm -rf "$OUT"
}
trap cleanup EXIT INT HUP TERM

start_trace() { # name command [args ...]
  Name=$1; shift
  CURRENT=$Name
  rm -f "$OUT/$Name.tr" "$OUT/$Name.out" "$OUT/$Name.dump"
  ktrace -i -f "$OUT/$Name.tr" "$@" > "$OUT/$Name.out" 2>&1
  RC=$?
  return "$RC"
}
finish_trace() {
  stop_trace
  kdump -f "$OUT/$Name.tr" > "$OUT/$Name.dump" 2>/dev/null || return 1
  return 0
}
no_pledge_violations() { # name
  if grep -q 'PLDG' "$OUT/$1.dump"; then
    echo "FAIL ktrace: $1 emitted pledge violations:"
    grep 'PLDG' "$OUT/$1.dump"
    return 1
  fi
  return 0
}
has_hardening_calls() { # name
  grep -q 'CALL  pledge' "$OUT/$1.dump" && grep -q 'CALL  unveil' "$OUT/$1.dump"
}
ready_daemon() {
  I=0
  while [ "$I" -lt 100 ]; do
    if rcctl check omnid >/dev/null 2>&1 \
       && /usr/local/bin/omnid status >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.05; I=$((I + 1))
  done
  return 1
}
ready_control() {
  I=0
  while [ "$I" -lt 100 ]; do
    if rcctl check omnid_control >/dev/null 2>&1 && [ -S /var/omnid-control/sock ]; then
      return 0
    fi
    sleep 0.05; I=$((I + 1))
  done
  return 1
}

[ "$(id -u)" = 0 ] || { echo "FAIL ktrace: must run as root"; exit 1; }
command -v ktrace >/dev/null && command -v kdump >/dev/null || {
  echo "FAIL ktrace: ktrace/kdump unavailable"; exit 1; }

# Positive control: the child's deliberate exec probe must abort under pledge.
Name=probe-child
start_trace "$Name" "$A/bin/w4_sys_test" harden-child
RC=$?
finish_trace "$Name" || fail "decode child probe trace"
grep -q 'PLDG  execve' "$OUT/$Name.dump" \
  && pass "positive control: forbidden child execve is stopped and recorded" \
  || fail "positive control: child execve did not produce PLDG execve"

# Parent probe: normal hardening and its permitted /dev/pf open must be clean.
Name=probe-parent
start_trace "$Name" "$A/bin/w4_sys_test" harden-parent
RC=$?
finish_trace "$Name" || fail "decode parent probe trace"
if [ "$RC" = 0 ] && no_pledge_violations "$Name" && has_hardening_calls "$Name"; then
  pass "parent probe: pledge+unveil present with zero violations"
else
  fail "parent probe: pledge/unveil or violation gate (exit=$RC)"
fi

# Production daemon restart and read-only operator activity.
Name=daemon
start_trace "$Name" /etc/rc.d/omnid restart
RC=$?
if [ "$RC" != 0 ]; then
  fail "traced daemon restart (exit=$RC)"
fi
ready_daemon || fail "daemon readiness after traced restart"
/usr/local/bin/omnid status > "$OUT/daemon-status.out" 2>&1; SR=$?
/usr/local/bin/omnid audit --quiet > "$OUT/daemon-audit.out" 2>&1; AR=$?
finish_trace "$Name" || fail "decode daemon trace"
if [ "$RC" = 0 ] && [ "$SR" = 0 ] && [ "$AR" = 0 ] && no_pledge_violations "$Name" \
   && has_hardening_calls "$Name"; then
  pass "daemon restart/status/audit: pledge+unveil present with zero violations"
else
  fail "daemon runtime attestation (status=$SR audit=$AR)"
fi

# Production control listener restart, finite status, and a bounded follow.
Name=control
start_trace "$Name" /etc/rc.d/omnid_control restart
RC=$?
ready_control || fail "control readiness after traced restart"
python3 "$T/control_client.py" /var/omnid-control/sock \
  /var/omnid-control/token 0 status > "$OUT/control-status.out" 2>&1; SR=$?
CONTROL_MAX_FRAMES=3 python3 "$T/control_client.py" /var/omnid-control/sock \
  /var/omnid-control/token 4 log 2 1 '' 1 > "$OUT/control-follow.out" 2>&1; FR=$?
finish_trace "$Name" || fail "decode control trace"
if [ "$RC" = 0 ] && [ "$SR" = 0 ] && [ "$FR" = 0 ] \
   && no_pledge_violations "$Name" && has_hardening_calls "$Name"; then
  pass "control restart/status/follow: pledge+unveil present with zero violations"
else
  fail "control runtime attestation (restart=$RC status=$SR follow=$FR)"
fi

if [ "$FAIL" = 0 ]; then
  echo "PASS ktrace [runtime] ($N checks)"
else
  echo "FAIL ktrace [runtime] ($N checks)"
fi
exit "$FAIL"
