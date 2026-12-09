#!/bin/sh
#  build_r1.sh — build the W4.x Ada shell port with the GNAT 16
#  toolchain on r1.  No gprbuild on the target: gnatmake drives the
#  closure (incl. the SPARK sources of ../spark-core/src, needed by
#  the Sha256_Hex and proved-core validator calls), the bind and
#  the link.  Builds BOTH differential mains.
set -e
A=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_sys_test" w4_sys_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_privsep_test" w4_privsep_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_store_test" w4_store_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_watcher_test" w4_watcher_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_sysctl_test" w4_sysctl_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_resolver_test" w4_resolver_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_route_test" w4_route_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_unbound_test" w4_unbound_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_dhcpd_test" w4_dhcpd_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_iked_test" w4_iked_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_bgpd_test" w4_bgpd_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_wg_test" w4_wg_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_iface_test" w4_iface_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_pf_test" w4_pf_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_registry_test" w4_registry_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_event_test" w4_event_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_toml_test" w4_toml_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_txn_test" w4_txn_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_rpc_test" w4_rpc_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_privops_test" w4_privops_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_privops_test" w4_privops_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_daemon_test" w4_daemon_test.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnidd-ada" omnidd.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-ada" omnid_main.adb
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-control-ada" omnid_control.adb
echo "built: w4_sys_test w4_privsep_test w4_store_test w4_watcher_test w4_sysctl_test w4_resolver_test w4_route_test w4_unbound_test w4_dhcpd_test w4_iked_test w4_bgpd_test w4_wg_test w4_iface_test w4_pf_test w4_registry_test w4_event_test w4_toml_test w4_txn_test w4_rpc_test w4_privops_test w4_daemon_test omnidd-ada omnid-ada omnid-control-ada"
