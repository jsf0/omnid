#!/bin/sh
#  Focused regression coverage for parser, resource, lock, transaction,
#  validation, and daemon invariants.  Portable checks run everywhere;
#  the remaining probes require the OpenBSD target and use private roots.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
R=$(cd "$A/.." && pwd)
OUT="$T/out/regressions"
ROOT="$OUT/roots"
OS=$(uname -s)
FAIL=0
mkdir -p "$OUT" "$A/bin" "$A/obj"

run_check() {
  name=$1
  shift
  log="$OUT/$name.log"
  if "$@" >"$log" 2>&1; then
    echo "PASS $name"
  else
    rc=$?
    echo "FAIL $name (exit $rc)"
    cat "$log"
    FAIL=1
  fi
}

build_ada() {
  name=$1
  log="$OUT/build-$name.log"
  if [ "$OS" = Linux ]; then
    gnatmake -q -j4 -D "$A/obj" \
      -I"$A/src" -I"$R/spark-core/src" \
      -o "$A/bin/$name" "$A/$name.adb" \
      -cargs -gnatws -ffunction-sections -fdata-sections \
      -largs -Wl,--gc-sections >"$log" 2>&1
  else
    gnatmake -q -j4 -D "$A/obj" \
      -I"$A/src" -I"$R/spark-core/src" \
      -o "$A/bin/$name" "$A/$name.adb" >"$log" 2>&1
  fi
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "FAIL build $name"
    cat "$log"
    return "$rc"
  fi
  return 0
}

run_check history-resources python3 "$T/test_history_resources.py"
run_check sys-open-flags python3 "$T/sys_open_flags_source_check.py"
run_check golden-path-independence python3 "$R/tests/test_golden_oracle.py"
for mode in c3 c4 c6; do
  run_check "daemon-source-$mode" \
    python3 "$T/daemon_source_check.py" "$mode" "$R"
done

for name in commit_comment_test json_unicode_test toml_depth_test; do
  if build_ada "$name"; then
    run_check "$name" "$A/bin/$name"
  else
    FAIL=1
  fi
done

if [ "$OS" = OpenBSD ]; then
  for name in sys_fd_test txn_snapshot_test txn_state_test \
              validation_concurrent_test validation_paths_test \
              validation_prepared_test unbound_validation_boundaries_test \
              unbound_validation_size_test store_probe; do
    if ! build_ada "$name"; then
      FAIL=1
    fi
  done
  if [ ! -x "$A/bin/sys_fd_helper" ]; then
    if cc -O2 -Wall -Wextra -o "$A/bin/sys_fd_helper" \
         "$T/sys_fd_helper.c" >"$OUT/build-sys-fd-helper.log" 2>&1; then
      :
    else
      cat "$OUT/build-sys-fd-helper.log"
      FAIL=1
    fi
  fi

  rm -rf "$ROOT"
  mkdir -p "$ROOT"
  if [ -x "$A/bin/sys_fd_test" ] && [ -x "$A/bin/sys_fd_helper" ]; then
    run_check sys-fd "$A/bin/sys_fd_test" "$A/bin/sys_fd_helper"
  fi
  for name in validation_concurrent_test validation_paths_test \
              validation_prepared_test unbound_validation_size_test; do
    root="$ROOT/${name%.adb}"
    mkdir -p "$root"
    if [ -x "$A/bin/$name" ]; then
      run_check "$name" "$A/bin/$name" "$root"
    fi
  done
  root="$ROOT/unbound-validation-boundaries"
  mkdir -p "$root"
  if [ -x "$A/bin/unbound_validation_boundaries_test" ]; then
    run_check unbound-validation-boundaries \
      "$A/bin/unbound_validation_boundaries_test" "$root" "$root/published"
  fi
  for mode in l4 l4unlink l4exception l5 l5rollback l6; do
    root="$ROOT/txn-state-$mode"
    mkdir -p "$root"
    if [ -x "$A/bin/txn_state_test" ]; then
      run_check "txn-state-$mode" "$A/bin/txn_state_test" "$root" "$mode"
    fi
  done
  for mode in diff status config debug_hash; do
    root="$ROOT/txn-snapshot-$mode"
    mkdir -p "$root"
    if [ -x "$A/bin/txn_snapshot_test" ]; then
      run_check "txn-snapshot-$mode" \
        "$A/bin/txn_snapshot_test" "$root" "$mode"
    fi
  done
  for mode in pending pending-raw pending-valid history history-boundaries; do
    root="$ROOT/store-$mode"
    mkdir -p "$root"
    if [ -x "$A/bin/store_probe" ]; then
      run_check "store-$mode" "$A/bin/store_probe" "$mode" "$root"
    fi
  done
  if [ -x "$A/bin/store_probe" ]; then
    for mode in replacement file-contention symlink hardlink; do
      run_check "store-lock-$mode" python3 "$T/store_lock_probe.py" \
        "$A/bin/store_probe" "$ROOT/store-lock" "$mode"
    done
  fi
else
  echo "SKIP OpenBSD runtime regressions"
fi

if [ "$FAIL" -eq 0 ]; then
  echo "PASS regressions"
else
  echo "FAIL regressions"
fi
exit "$FAIL"
