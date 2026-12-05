#!/bin/sh
#  run_iface.sh — the W4.5.9 differential: the Ada Omnid.Iface
#  port vs the VERBATIM src/adapters/iface.rs.  Fixtures under
#  /tmp/omnid-iface-*; ifconfig is NEVER executed (all mutator
#  seams record only; reads are fixture-backed).  The
#  create-when-missing arm uses the .HIDDEN visibility flag
#  (if_create deletes it — both sides implement the identical
#  fixture side-effect).  Wireless artifacts are REAL files under
#  <root>/artifacts on both sides; the a.wlan_apply path is
#  printed ROOT-RELATIVE so the transcripts carry no roots.
#
#  Recorded liberty (documented in iface_mode): parse_addr_prefix
#  plen '+'/leading-zero forms are outside the corpus (u8::from_str
#  accepts them, the PROVED core's grammar does not) — the
#  dhcpd/route precedent.
#
#  Sample fixtures use OCTAL printf escapes for the raw bytes
#  (\012 LF, \015 CR, \011 TAB, \134 backslash, \042 quote) — no
#  double-escape ambiguity.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"

echo "== building oracle (cargo --offline)"
(cd "$T/sys_oracle" && cargo build --release --offline) \
  > "$OUT/oracle-build.log" 2>&1 \
  || { echo "oracle build FAILED:"; tail -30 "$OUT/oracle-build.log"; exit 1; }

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

#  the sample corpus (byte-identical on both sides)
seed_samples() {
  R="$1"
  mkdir -p "$R/samples" "$R/ifaces" "$R/artifacts"

  printf 'lo1: flags=2008049<UP,LOOPBACK,RUNNING,MULTICAST,LRO> mtu 8000\012\011index 6 priority 0 llprio 3\012\011groups: lo\012\011description: omnid test iface\012\011inet 127.0.1.1 netmask 0xffffffff\012\011inet 127.0.1.2 netmask 0xffffff00\012' > "$R/samples/sample.txt"

  printf 'vio0: flags=6808843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4,LRO> mtu 1500\012\011inet 45.77.111.139 netmask 0xfffffe00 broadcast 45.77.111.255\012' > "$R/samples/vio.txt"

  printf 'athn0: flags=8943<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\012\011index 4 priority 4 llprio 3\012\011media: IEEE802.11 autoselect mode 11n hostap\012\011status: active\012\011ieee80211: nwid AccessPointName chan 1  wpakey wpaprotos wpa2\012\011inet 192.168.2.1 netmask 0xffffff00 broadcast 192.168.2.255\012' > "$R/samples/wlan.txt"

  printf 'athn0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011ieee80211: nwid \042My Net\042 chan 6 wpakey\012' > "$R/samples/nwidq.txt"

  #  nwid escapes: \n \" \\ \t (raw backslash sequences in the file)
  printf 'athn0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011ieee80211: nwid \042a\134nb\134\042c\134\134d\134te f\042 chan 6 wpakey\012' > "$R/samples/nesc.txt"

  #  opening quote with no closing one: the quote STAYS in the nwid
  printf 'athn0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011ieee80211: nwid \042My Net\012' > "$R/samples/nwidqopen.txt"

  #  " chan " inside the nwid cuts it AND feeds the token scan
  printf 'athn0: flags=8943<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011ieee80211: nwid my chan 5 net wpakey\012' > "$R/samples/nwidchan.txt"

  #  nwid cut by the bssid / nwkey / wpakey delimiters; two
  #  ieee80211 lines MERGE into one WlanState
  printf 'athn0: flags=8943<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011ieee80211: nwid apone bssid 00:11:22:33:44:55 chan 2\012\011ieee80211: nwid aptwo nwkey 0x123\012\011ieee80211: nwid apthree wpakey\012' > "$R/samples/nwidcut.txt"

  printf 'gif0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\012\011inet 10.99.7.1 --> 10.99.7.2 netmask 0xffffff00\012' > "$R/samples/ptp.txt"

  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011description: flags=<DOWN mtu 9000 attack\012\011inet 10.0.0.1 netmask 0xffffff00\012' > "$R/samples/hostile.txt"

  #  the .lines() terminator rules: CRLF, a double CR (inner kept),
  #  a final lone CR (kept), no trailing LF after it
  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\015\012\011description: edge\015\015\012\011inet 10.0.0.1 netmask 0xffffff00\015\012\011ieee80211: nwid ap chan 6\015' > "$R/samples/crlf.txt"

  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011inet 10.0.0.1 netmask 0x0000ff00\012\011inet 10.0.0.2\012\011inet 10.0.0.3 netmask 0xZZ\012' > "$R/samples/noncontig.txt"

  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011inet 10.0.0.1 netmask 0x00000000\012\011inet 10.0.0.2 netmask 0xffffffff\012\011inet 10.0.0.3 netmask 0xfffffffe\012' > "$R/samples/zeromask.txt"

  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011media: IEEE802.11 autoselect mode 11n hostap\012\011inet 10.0.0.1 netmask 0xffffff00\012' > "$R/samples/mediaonly.txt"

  #  "mode" followed by "hostap": BOTH ifs fire (mode consumes
  #  "hostap" as its value)
  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011media: x mode hostap\012' > "$R/samples/medianoval.txt"

  printf 'athn0: flags=8943<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011ieee80211: nwid ap chan zz wpakey\012\011ieee80211: nwid ap2 chan\012' > "$R/samples/chandrop.txt"

  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 08000\012' > "$R/samples/mtuzero.txt"

  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 4294967296\012' > "$R/samples/mtuover.txt"

  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> lladdr aa:bb:cc:dd:ee:ff\012' > "$R/samples/mtunone.txt"

  printf 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011description: \012\011description:x\012\011description:   padded text   \012' > "$R/samples/descempty.txt"

  printf 'em0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500\012\011inet 10.0.0.1 netmask 0xffffff00\012' > "$R/samples/uponly.txt"

  printf 'athn0: flags=8943<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\012\011media: IEEE802.11 autoselect mode 11g\012\011ieee80211: nwid first chan 1\012\011ieee80211: nwid second wpakey\012\011media: autoselect hostap\012' > "$R/samples/wlan2.txt"

  #  the create-when-missing fixture: seeded but HIDDEN
  printf 'em9: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 32768\012' > "$R/ifaces/em9.txt"
  printf '' > "$R/ifaces/em9.HIDDEN"
}

OROOT=/tmp/omnid-iface-oracle
AROOT=/tmp/omnid-iface-ada
rm -rf "$OROOT" "$AROOT"
seed_samples "$OROOT"
seed_samples "$AROOT"

#  the secret fixtures (the REAL secret-store paths; the driver
#  seeds, both sides only READ)
SEC=/var/omnid/secrets
mkdir -p "$SEC"
printf 'VerySecretKey123\n' > "$SEC/omnid-if-wpakey"
printf 'abc\n' > "$SEC/omnid-if-short"
printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n' > "$SEC/omnid-if-long"
printf 'abc defg\n' > "$SEC/omnid-if-space"
rm -f "$SEC/omnid-if-miss"

W4_SVC_ROOT="$OROOT" "$T/sys_oracle/target/release/sys_oracle" iface "$OROOT" \
  > "$OUT/oracle-iface.txt" 2> "$OUT/oracle-iface.err"
"$A/bin/w4_iface_test" "$AROOT" \
  > "$OUT/ada-iface.txt" 2> "$OUT/ada-iface.err"

#  the fixtures are done being read either way
rm -f "$SEC"/omnid-if-*

if [ ! -s "$OUT/oracle-iface.txt" ] || [ ! -s "$OUT/ada-iface.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-iface.err" "$OUT/ada-iface.err"
  exit 1
fi

if diff -u "$OUT/oracle-iface.txt" "$OUT/ada-iface.txt" \
     > "$OUT/diff-iface.txt"; then
  L=$(wc -l < "$OUT/ada-iface.txt" | tr -d ' ')
  echo "PASS parity [iface] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  echo "FAIL parity [iface] — see $OUT/diff-iface.txt"
  head -60 "$OUT/diff-iface.txt"
  exit 1
fi
