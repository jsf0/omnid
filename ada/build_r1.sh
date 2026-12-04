#!/bin/sh
#  build_r1.sh — build the W4.1 Ada sys port with the GNAT 16
#  toolchain on r1.  No gprbuild on the target: gnatmake drives the
#  closure (incl. the SPARK sources of ../spark-core/src, needed by
#  Omnid.Sys' Sha256_Hex wrapper over the proved core), the bind and
#  the link.
set -e
A=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_sys_test" w4_sys_test.adb
echo "built: $A/bin/w4_sys_test"
