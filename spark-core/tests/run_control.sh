#!/bin/sh
# run_control.sh — W5.1 protocol + W5.2 field-access conformance.
# This is a NEW protocol, so there is no Rust predecessor to use as a
# verbatim oracle.  These are specification goldens; W5.2 adds the
# required differential against the existing CLI-over-UDS behavior.
set -e
cd "$(dirname "$0")/.."
mkdir -p tests/out/control tests/out/control-obj

gnatmake -D tests/out/control-obj -I./src \
  -o tests/out/control_harness tests/control_harness.adb >/dev/null
gnatmake -D tests/out/control-obj -I./src \
  -o tests/out/control_fields_harness tests/control_fields_harness.adb >/dev/null

PASS=0
FAIL=0
check() { # label frame token expected
    actual=$(./tests/out/control_harness "$2" "$3")
    if [ "$actual" = "$4" ]; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
        printf 'FAIL %s: expected [%s], got [%s]\n' "$1" "$4" "$actual"
    fi
}

check_fields() { # label frame expected-file
    ./tests/out/control_fields_harness "$2" > "$D/fields.actual"
    if cmp -s "$D/fields.actual" "$3"; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
        printf 'FAIL fields %s:\n' "$1"
        diff -u "$3" "$D/fields.actual" || true
    fi
}

D=tests/out/control
printf 'aaaaaaaaaaaaaaaa' > "$D/token"
printf 'bbbbbbbbbbbbbbbb' > "$D/wrong"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,6:status,END\n' > "$D/status.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,5:check,END\n' > "$D/check.frame"
printf '[management]\nprotect = true\nports = [22, 2222]\n' > "$D/load.payload"
N=$(wc -c < "$D/load.payload" | tr -d '[:space:]')
{
    printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,4:load,%s:' "$N"
    cat "$D/load.payload"
    printf ',END\n'
} > "$D/load.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,8:rollback,1:7,END\n' > "$D/rollback.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,8:rollback,0:,END\n' > "$D/rollback-empty.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,8:rollback,2:+7,END\n' > "$D/rollback-plus.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,8:rollback,2:07,END\n' > "$D/rollback-leading-zero.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,8:rollback,20:18446744073709551615,END\n' > "$D/rollback-u64max.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,8:rollback,20:18446744073709551616,END\n' > "$D/rollback-overflow.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,6:commit,3:300,12:test: change,END\n' > "$D/commit.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,7:confirm,END\n' > "$D/confirm.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,4:diff,END\n' > "$D/diff.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,7:history,END\n' > "$D/history.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,10:debug_hash,END\n' > "$D/debug-hash.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,9:secret_ls,END\n' > "$D/secret-ls.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,9:secret_rm,7:wg-peer,END\n' > "$D/secret-rm.frame"
printf 'key,part\nsecond:part\n' > "$D/secret.payload"
N=$(wc -c < "$D/secret.payload" | tr -d '[:space:]')
{
    printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,10:secret_set,7:wg-peer,%s:' "$N"
    cat "$D/secret.payload"
    printf ',END\n'
} > "$D/secret-set.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,5:audit,1:1,1:0,END\n' > "$D/audit.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,3:log,2:25,1:1,4:warn,1:0,END\n' > "$D/log.frame"

# Protocol and semantic rejection cases.
: > "$D/empty.frame"
printf 'OMNID/2\n16:aaaaaaaaaaaaaaaa,6:status,END\n' > "$D/bad-version.frame"
printf 'OMNID/1\n016:aaaaaaaaaaaaaaaa,6:status,END\n' > "$D/leading-zero-length.frame"
printf 'OMNID/1\n99999999:aaaaaaaaaaaaaaaa,6:status,END\n' > "$D/overflow-length.frame"
printf 'OMNID/1\n16:aaa' > "$D/truncated.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa;6:status,END\n' > "$D/bad-comma.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,6:status,' > "$D/missing-end.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,6:status,STOP\n' > "$D/bad-end.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,6:status,1:x,END\n' > "$D/extra-arg.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,4:load,END\n' > "$D/missing-load-arg.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,6:commit,2:+3,0:,END\n' > "$D/commit-plus.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,5:audit,1:2,1:0,END\n' > "$D/audit-bad-flag.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,3:log,2:25,1:0,4:info,1:0,END\n' > "$D/log-bad-severity.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,7:unknown,END\n' > "$D/unknown.frame"
printf 'OMNID/1\n3:aaa,6:status,END\n' > "$D/short-token.frame"
printf 'OMNID/1\n16:aaaaaaaaaaaaaaaa,4:load,0:,END\n' > "$D/load-empty.frame"

# Exact token/secret/frame boundaries and deterministic arbitrary-byte
# robustness inputs.  Netstring lengths are computed, never hand-counted.
python3 - "$D" <<'PY'
from pathlib import Path
import random
import sys

d = Path(sys.argv[1])
def field(b):
    return str(len(b)).encode() + b":" + b + b","
def frame(token, op, *args):
    return b"OMNID/1\n" + field(token) + field(op) + b"".join(field(a) for a in args) + b"END\n"

t256 = b"x" * 256
(d / "token256").write_bytes(t256)
(d / "token256.frame").write_bytes(frame(t256, b"status"))
(d / "token257.frame").write_bytes(frame(b"x" * 257, b"status"))
(d / "secret-4096.frame").write_bytes(frame(b"a" * 16, b"secret_set", b"wg-peer", b"s" * 4096))
(d / "secret-4097.frame").write_bytes(frame(b"a" * 16, b"secret_set", b"wg-peer", b"s" * 4097))
(d / "too-large.frame").write_bytes(b"z" * (4 * 1024 * 1024 + 4097))
rng = random.Random(0x0B1D)
for i in range(128):
    n = rng.randrange(0, 768)
    (d / ("fuzz-%03d.frame" % i)).write_bytes(rng.randbytes(n))
PY

check 'authenticated status' "$D/status.frame" "$D/token" 'ACCEPT status'
check 'wrong token denied' "$D/status.frame" "$D/wrong" 'DENY status'
check 'authenticated check' "$D/check.frame" "$D/token" 'ACCEPT check'
check 'raw TOML load payload' "$D/load.frame" "$D/token" 'ACCEPT load'
check 'rollback N' "$D/rollback.frame" "$D/token" 'ACCEPT rollback'
check 'rollback pending' "$D/rollback-empty.frame" "$D/token" 'ACCEPT rollback'
check 'rollback rejects sign' "$D/rollback-plus.frame" "$D/token" 'REJECT rollback'
check 'rollback rejects leading zero' "$D/rollback-leading-zero.frame" "$D/token" 'REJECT rollback'
check 'rollback u64 max' "$D/rollback-u64max.frame" "$D/token" 'ACCEPT rollback'
check 'rollback u64 overflow' "$D/rollback-overflow.frame" "$D/token" 'REJECT rollback'
check 'auth precedes integer validation' "$D/rollback-overflow.frame" "$D/wrong" 'DENY rollback'
check 'commit timer and raw comment' "$D/commit.frame" "$D/token" 'ACCEPT commit'
check 'confirm' "$D/confirm.frame" "$D/token" 'ACCEPT confirm'
check 'diff' "$D/diff.frame" "$D/token" 'ACCEPT diff'
check 'history' "$D/history.frame" "$D/token" 'ACCEPT history'
check 'debug hash' "$D/debug-hash.frame" "$D/token" 'ACCEPT debug_hash'
check 'secret list' "$D/secret-ls.frame" "$D/token" 'ACCEPT secret_ls'
check 'secret remove' "$D/secret-rm.frame" "$D/token" 'ACCEPT secret_rm'
check 'secret set raw content' "$D/secret-set.frame" "$D/token" 'ACCEPT secret_set'
check 'audit fix and quiet flags' "$D/audit.frame" "$D/token" 'ACCEPT audit'
check 'log count severity and flags' "$D/log.frame" "$D/token" 'ACCEPT log'
check 'empty frame' "$D/empty.frame" "$D/token" 'REJECT unknown'
check 'wrong version' "$D/bad-version.frame" "$D/token" 'REJECT unknown'
check 'leading zero field length' "$D/leading-zero-length.frame" "$D/token" 'REJECT unknown'
check 'overflowing field length' "$D/overflow-length.frame" "$D/token" 'REJECT unknown'
check 'truncated field' "$D/truncated.frame" "$D/token" 'REJECT unknown'
check 'missing field comma' "$D/bad-comma.frame" "$D/token" 'REJECT unknown'
check 'missing END' "$D/missing-end.frame" "$D/token" 'REJECT unknown'
check 'wrong END' "$D/bad-end.frame" "$D/token" 'REJECT unknown'
check 'extra argument' "$D/extra-arg.frame" "$D/token" 'REJECT unknown'
check 'missing load argument' "$D/missing-load-arg.frame" "$D/token" 'REJECT unknown'
check 'commit rejects signed timer' "$D/commit-plus.frame" "$D/token" 'REJECT commit'
check 'audit rejects nonbinary flag' "$D/audit-bad-flag.frame" "$D/token" 'REJECT audit'
check 'log rejects unknown severity' "$D/log-bad-severity.frame" "$D/token" 'REJECT log'
check 'unknown verb with valid token' "$D/unknown.frame" "$D/token" 'REJECT unknown'
check 'unknown verb with wrong token' "$D/unknown.frame" "$D/wrong" 'DENY unknown'
check 'short presented token' "$D/short-token.frame" "$D/token" 'DENY status'
check 'empty load payload' "$D/load-empty.frame" "$D/token" 'ACCEPT load'
check '256-byte token' "$D/token256.frame" "$D/token256" 'ACCEPT status'
check '257-byte token denied' "$D/token257.frame" "$D/token256" 'DENY status'
check '4096-byte secret' "$D/secret-4096.frame" "$D/token" 'ACCEPT secret_set'
check '4097-byte secret rejected' "$D/secret-4097.frame" "$D/token" 'REJECT secret_set'
check 'frame cap enforced before parse' "$D/too-large.frame" "$D/token" 'REJECT too_large'

# Arbitrary bytes must always produce a classified result and exit zero;
# command substitution under set -e makes any exception/crash a hard fail.
for f in "$D"/fuzz-*.frame; do
    actual=$(./tests/out/control_harness "$f" "$D/token")
    case "$actual" in
        ACCEPT*|DENY*|REJECT*) PASS=$((PASS + 1)) ;;
        *) FAIL=$((FAIL + 1)); printf 'FAIL arbitrary input %s: [%s]\n' "$f" "$actual" ;;
    esac
done

printf '1:16:aaaaaaaaaaaaaaaa\n2:6:status\n3:-\n4:-\n5:-\n6:-\n' > "$D/fields-status.expected"
printf '1:16:aaaaaaaaaaaaaaaa\n2:8:rollback\n3:1:7\n4:-\n5:-\n6:-\n' > "$D/fields-rollback.expected"
printf '1:-\n2:-\n3:-\n4:-\n5:-\n6:-\n' > "$D/fields-invalid.expected"
check_fields 'status fields' "$D/status.frame" "$D/fields-status.expected"
check_fields 'rollback fields' "$D/rollback.frame" "$D/fields-rollback.expected"
check_fields 'invalid frame fields' "$D/bad-version.frame" "$D/fields-invalid.expected"

echo "control conformance: $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
