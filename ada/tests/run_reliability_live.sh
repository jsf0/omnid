#!/bin/ksh
# Destructive-but-reversible live watchdog verification for the dedicated r1 lab.
# Do not run concurrently with other omnid validation or operator changes.
set -u
T=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-/root/omnid-reliability-audit/watchdog-live.log}
BEFORE=$(sha256 /var/omnid/committed.conf /var/omnid-control/token)
ps -ax -o pid,ppid,user,state,comm | awk 'NR==1 || $5=="omnidd"' > /tmp/omnid-watchdog-before.ps
ROW=$(awk '$3=="_omnid" && $5=="omnidd" {print $1 ":" $2}' /tmp/omnid-watchdog-before.ps)
CHILD=${ROW%%:*}
PARENT=${ROW##*:}
if [ -z "$ROW" ] || [ -z "$PARENT" ]; then
    echo 'FAIL watchdog could not identify parent' | tee "$OUT"
    exit 1
fi
(
    sleep 90
    kill -CONT "$PARENT" 2>/dev/null
) &
SAFETY=$!
kill -STOP "$PARENT" || {
    echo 'FAIL watchdog SIGSTOP failed' | tee "$OUT"
    exit 1
}
echo "stopped parent=$PARENT child=$CHILD; waiting 60s for autonomous recovery" > "$OUT"
sleep 60
NEWROW=$(ps -ax -o pid,ppid,user,state,comm | awk '$3=="_omnid" && $5=="omnidd" {print $1 ":" $2}')
NEWCHILD=${NEWROW%%:*}
NEW_PARENT=${NEWROW##*:}
OVERALL=0
{
    if [ -n "$NEW_PARENT" ] && [ "$NEW_PARENT" != "$PARENT" ]; then
        echo "PASS watchdog replaced stalled parent autonomously ($PARENT -> $NEW_PARENT)"
    else
        echo "FAIL watchdog did not replace stalled parent (old=$PARENT new=$NEW_PARENT)"
        OVERALL=1
    fi
    if [ -n "$NEWCHILD" ] && [ "$NEWCHILD" != "$CHILD" ]; then
        echo "PASS watchdog started a fresh child ($CHILD -> $NEWCHILD)"
    else
        echo "FAIL watchdog did not start a fresh child"
        OVERALL=1
    fi
    if grep -q 'PARENT_WATCHDOG' /var/log/daemon; then
        echo 'PASS watchdog emitted a distinct operator event'
    else
        echo 'FAIL watchdog operator event missing'
        OVERALL=1
    fi
} >> "$OUT"
# Compatibility with the pre-fix build: resume the old parent if it still exists.
kill -CONT "$PARENT" 2>/dev/null
sleep 10
omnid status > /tmp/omnid-watchdog-status.out 2>&1
RC=$?
cat /tmp/omnid-watchdog-status.out >> "$OUT"
if [ $RC -ne 0 ]; then
    echo "FAIL post-watchdog status rc=$RC" >> "$OUT"
    OVERALL=1
else
    echo 'PASS post-watchdog status healthy' >> "$OUT"
fi
AFTER=$(sha256 /var/omnid/committed.conf /var/omnid-control/token)
if [ "$BEFORE" != "$AFTER" ]; then
    echo 'FAIL committed config or control token changed' >> "$OUT"
    OVERALL=1
else
    echo 'PASS committed config and control token preserved' >> "$OUT"
fi
kill "$SAFETY" 2>/dev/null
cat "$OUT"
exit "$OVERALL"
