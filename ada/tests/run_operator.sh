#!/bin/sh
# Focused CLI and config-diff regressions. No access to the running daemon.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
mkdir -p "$A/bin" "$A/obj"
cd "$A"
gnatmake -q -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-ada" omnid_main.adb
gnatmake -q -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/operator_diff_test" operator_diff_test.adb
gnatmake -q -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/operator_diff_budget_test" operator_diff_budget_test.adb
"$A/bin/operator_diff_budget_test"
if python3 "$T/operator_regression.py" "$A/bin/omnid-ada" "$A/bin/operator_diff_test"; then
  echo 'PASS operator regressions'
else
  echo 'FAIL operator regressions'
  exit 1
fi