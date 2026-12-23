#!/bin/ksh
# Isolated DNSSEC anchor installer-boundary regression; runs as root on r1.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
HELPER="$ROOT/tools/install_unbound_anchor.py"
PYTHON=$(command -v python3)
FIX=/var/tmp/omnid-unbound-anchor-regression
MOCK="$FIX/mock-bin"
PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "PASS unbound-anchor [$PASS] $1"; }
fail() { FAIL=$((FAIL + 1)); echo "FAIL unbound-anchor: $1"; }
cleanup() { rm -rf -- "$FIX"; }
trap cleanup EXIT INT HUP TERM
[ "$(id -u)" = 0 ] || { echo "FAIL unbound-anchor: must run as root"; exit 1; }
if [ ! -f "$HELPER" ]; then
  echo "FAIL unbound-anchor: safe helper is missing: $HELPER"
  exit 1
fi
rm -rf -- "$FIX"
mkdir -p "$FIX/mock-bin" "$FIX/empty-bin"
cat > "$MOCK/unbound-anchor" <<'EOF'
#!/bin/ksh
[ "$1" = "-a" ] || exit 2
printf '; synthetic RFC5011 anchor\n' > "$2"
EOF
chmod 0755 "$MOCK/unbound-anchor"
run_helper() {
  PATH="$MOCK:/usr/bin:/usr/sbin:/bin:/sbin:/usr/local/bin" \
    python3 "$HELPER" "$FIX/service/db/root.key" _unbound
}
run_helper_without_generator() {
  PATH="$FIX/empty-bin" "$PYTHON" "$HELPER" "$FIX/service/db/root.key" _unbound
}
reset_tree() {
  rm -rf -- "$FIX/service"
  mkdir -p "$FIX/service/db"
  chmod 0755 "$FIX/service" "$FIX/service/db"
  chown _unbound:_unbound "$FIX/service/db"
}

# Positive control: a valid root-owned anchor is copied to a fresh service-owned inode.
reset_tree
printf 'valid-anchor-content\n' > "$FIX/service/db/root.key"
chmod 0600 "$FIX/service/db/root.key"
if run_helper && [ "$(cat "$FIX/service/db/root.key")" = valid-anchor-content ] \
   && [ "$(stat -f %Su "$FIX/service/db/root.key")" = _unbound ] \
   && [ "$(stat -f %l "$FIX/service/db/root.key")" = 1 ]; then
  pass "valid anchor content is preserved on a fresh single-link inode"
else
  fail "valid-anchor positive control"
fi

# A multiply linked source must be refused without touching the external inode.
reset_tree
printf 'external-owner-and-content-must-survive\n' > "$FIX/external"
chmod 0600 "$FIX/external"
HASH=$(sha256 "$FIX/external")
ln "$FIX/external" "$FIX/service/db/root.key"
if ! run_helper >/dev/null 2>&1 \
   && [ "$(stat -f %Su "$FIX/external")" = root ] \
   && [ "$(sha256 "$FIX/external")" = "$HASH" ]; then
  pass "hardlinked anchor is refused without changing the external inode"
else
  fail "hardlinked anchor boundary"
fi

# A symlink must be refused without reading/changing its target.
reset_tree
printf 'symlink-target-must-survive\n' > "$FIX/external"
chmod 0600 "$FIX/external"
HASH=$(sha256 "$FIX/external")
ln -s "$FIX/external" "$FIX/service/db/root.key"
if ! run_helper >/dev/null 2>&1 \
   && [ "$(stat -f %Su "$FIX/external")" = root ] \
   && [ "$(sha256 "$FIX/external")" = "$HASH" ]; then
  pass "symlinked anchor is refused without following its target"
else
  fail "symlinked anchor boundary"
fi

# Non-regular input fails without a blocking open.
reset_tree
mkfifo "$FIX/service/db/root.key"
timeout 10 ksh -c 'PATH="$1:/usr/bin:/usr/sbin:/bin:/sbin:/usr/local/bin" python3 "$2" "$3" _unbound' \
  ksh "$MOCK" "$HELPER" "$FIX/service/db/root.key" >/dev/null 2>&1
RC=$?
if [ "$RC" -ne 0 ] && [ "$RC" -ne 124 ]; then
  pass "FIFO anchor is rejected without blocking"
else
  fail "FIFO anchor was not rejected within deadline (rc=$RC)"
fi

# A root-owned but shared staging parent still lets another identity replace
# the staged inode between descriptor validation and rename.
reset_tree
printf 'shared-parent-anchor\n' > "$FIX/service/db/root.key"
chmod 0777 "$FIX/service"
if ! run_helper >/dev/null 2>&1 \
   && [ "$(cat "$FIX/service/db/root.key")" = shared-parent-anchor ]; then
  pass "group/other-writable staging parent is refused"
else
  fail "shared staging-parent boundary"
fi

# Missing input invokes the generator only at a root-owned staging path.
reset_tree
if run_helper && [ "$(cat "$FIX/service/db/root.key")" = "; synthetic RFC5011 anchor" ] \
   && [ "$(stat -f %Su "$FIX/service/db/root.key")" = _unbound ] \
   && [ ! -e "$FIX/service/db/root.key.tmp" ]; then
  pass "missing anchor is generated into staging and atomically installed"
else
  fail "missing-anchor generation control"
fi

# Missing generator fails closed unless offline operation is explicit.
reset_tree
if ! run_helper_without_generator >/dev/null 2>&1 \
   && [ ! -e "$FIX/service/db/root.key" ]; then
  pass "missing generator fails closed by default"
else
  fail "missing generator default boundary"
fi
reset_tree
OMNID_ALLOW_OFFLINE_ANCHOR=1 run_helper_without_generator >/dev/null 2>&1
if [ "$?" -eq 0 ] && [ ! -e "$FIX/service/db/root.key" ]; then
  pass "explicit offline mode permits installation without an anchor"
else
  fail "explicit offline mode boundary"
fi

printf 'unbound-anchor-regression PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
exit "$FAIL"
