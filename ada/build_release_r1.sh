#!/bin/sh
#  build_release_r1.sh — production-only OpenBSD/GNAT build.  Unlike
#  build_r1.sh (the complete differential battery), this builds just the
#  three shipped Ada entry points, including every proved-core dependency.
set -e
A=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$A/bin" "$A/obj"
cd "$A"
echo "ada-release: gnatmake omnidd"
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnidd-ada" omnidd.adb
echo "ada-release: gnatmake omnid"
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-ada" omnid_main.adb
echo "ada-release: gnatmake omnid_control"
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-control-ada" omnid_control.adb
python3 "$A/../tools/check_io_boundary.py" --obj "$A/obj"
echo "ada-release: built omnidd-ada + omnid-ada + omnid-control-ada"
