#!/bin/sh
# Host: compile-only shipped OpenBSD mains; execute only portable, fixture-backed tests.
# OpenBSD: additionally exercise the real read-only parent IfShow path, never IfAlias.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
OBJ=$(mktemp -d "${TMPDIR:-/tmp}/omnid-io-check.XXXXXXXX")
trap 'rm -rf "$OBJ"' EXIT
cd "$OBJ"
build() { gnatmake -q -j4 -I"$ROOT/ada/src" -I"$ROOT/spark-core/src" "$@"; }
for m in omnidd omnid_main omnid_control; do build -c "$ROOT/ada/$m.adb" -cargs -gnatws; done
python3 "$ROOT/tools/check_io_boundary.py" --obj "$OBJ"
python3 "$ROOT/tests/test_io_boundary_gate.py"
python3 "$ROOT/tests/test_runall_runner.py"
python3 "$ROOT/tests/test_cli_usage_divergence.py"
python3 "$ROOT/ada/tests/test_history_retention.py"
for t in raw_ifconfig blank_ifconfig; do
  if build -c "$ROOT/tests/compile-negative/$t.adb" >"$t.log" 2>&1; then
    printf 'FAIL: %s unexpectedly compiled\n' "$t"; exit 1
  fi
  case $t in
    raw_ifconfig) if ! grep -Eq 'expected.*Exec_Plan' "$t.log" || ! grep -q 'Req_T' "$t.log"; then cat "$t.log"; exit 1; fi;;
    blank_ifconfig) grep -Eq 'unconstrained subtype|indefinite subtype' "$t.log" || { cat "$t.log"; exit 1; };;
  esac
  printf 'PASS compile refusal: %s\n' "$t"
done
# Isolate these objects from the compile-only mains. Linux does not provide
# OpenBSD syscalls: section GC keeps unused target-only bindings out of fixture binaries.
mkdir fixtures; cd fixtures
for t in boundary_plan_test boundary_fields_test boundary_octets_test boundary_control_test boundary_transactions_test boundary_restore_test boundary_directory_test boundary_route_test boundary_logs_test boundary_wg_observation_test boundary_pf_marker_test boundary_public_values_test boundary_artifact_test boundary_effect_test boundary_file_test boundary_evidence_test boundary_observation_test boundary_operator_test boundary_reply_test boundary_event_test boundary_executor_test boundary_observation_adapters_test; do
  case $t in boundary_plan_test|boundary_fields_test|boundary_octets_test|boundary_control_test|boundary_transactions_test|boundary_restore_test|boundary_directory_test|boundary_route_test|boundary_logs_test|boundary_wg_observation_test|boundary_pf_marker_test|boundary_public_values_test|boundary_artifact_test|boundary_effect_test|boundary_file_test|boundary_evidence_test) file="$ROOT/spark-core/tests/$t.adb";; *) file="$ROOT/ada/$t.adb";; esac
  if [ "$(uname -s)" = OpenBSD ]; then build "$file" -cargs -gnatws;
  else build "$file" -cargs -gnatws -ffunction-sections -fdata-sections -largs -Wl,--gc-sections; fi
  "./$t"
done
if [ "$(uname -s)" = OpenBSD ]; then
  build "$ROOT/ada/boundary_native_test.adb" -cargs -gnatws; ./boundary_native_test
  build "$ROOT/ada/boundary_rpc_schema_test.adb" -cargs -gnatws; ./boundary_rpc_schema_test
  build "$ROOT/ada/boundary_log_test.adb" -cargs -gnatws; mkdir log-test; ./boundary_log_test "$OBJ/fixtures/log-test"
  build "$ROOT/ada/boundary_artifact_observation_test.adb" -cargs -gnatws; mkdir artifact-test; ./boundary_artifact_observation_test "$OBJ/fixtures/artifact-test"
  build "$ROOT/ada/boundary_managed_files_test.adb" -cargs -gnatws; mkdir managed-test; ./boundary_managed_files_test "$OBJ/fixtures/managed-test"
  build "$ROOT/ada/boundary_bgp_test.adb" -cargs -gnatws; mkdir bgp-test; ./boundary_bgp_test "$OBJ/fixtures/bgp-test"
  build "$ROOT/ada/boundary_store_test.adb" -cargs -gnatws; mkdir store-test
  OMNID_EVENT_LOG="$OBJ/fixtures/store-test/events.jsonl" ./boundary_store_test "$OBJ/fixtures/store-test"
fi
printf 'PASS I/O boundary gates\n'