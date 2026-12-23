#!/bin/sh
#  build_r1.sh — build the Ada differential harnesses and daemon with
#  the GNAT 16 toolchain on the target.  No gprbuild: gnatmake drives the
#  closure (incl. the SPARK sources of ../spark-core/src, needed by
#  the Sha256_Hex and proved-core validator calls), the bind and
#  the link.  Builds BOTH differential mains.
set -e
A=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/sys_test" sys_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/privsep_test" privsep_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/store_test" store_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/watcher_test" watcher_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/sysctl_test" sysctl_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/resolver_test" resolver_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/route_test" route_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/unbound_test" unbound_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/dhcpd_test" dhcpd_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/iked_test" iked_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/bgpd_test" bgpd_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/wg_test" wg_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/iface_test" iface_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/pf_test" pf_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/registry_test" registry_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/event_test" event_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/toml_test" toml_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/txn_test" txn_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/rpc_test" rpc_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/privops_test" privops_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/daemon_test" daemon_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnidd-ada" omnidd.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-ada" omnid_main.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-control-ada" omnid_control.adb
echo "built: sys_test privsep_test store_test watcher_test sysctl_test resolver_test route_test unbound_test dhcpd_test iked_test bgpd_test wg_test iface_test pf_test registry_test event_test toml_test txn_test rpc_test privops_test daemon_test omnidd-ada omnid-ada omnid-control-ada"
