#!/bin/sh
#  run_wg.sh — the W4.5.8 differential: the Ada Omnid.Wg port vs
#  the VERBATIM src/adapters/wg.rs.  Fixtures under
#  /tmp/omnid-wg-*; wg(8)/ifconfig are NEVER executed (all seams
#  record only).  The X25519 KAT is asserted here: the transcript
#  must contain the RFC 7748 6.1 Alice public key.  Secrets seed
#  the REAL /var/omnid/secrets with inert omnid-wg-* names —
#  removed afterwards; never referenced by the live config.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

#  the fixture seed function: one tree of samples + live
#  variants per side, identical content
seed_tree() {
  R="$1"
  mkdir -p "$R/samples" "$R/live" "$R/ifaces" "$R/wg-tmp"

  #  the parser samples (the wg.rs unit-test SAMPLE + variants)
  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51820\n\twgpubkey zzD1Ohm0tRlkBBtVhmMWd4ncMNp9EWKkx9zU3A9XC3Q=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 25 (sec)\n\t\twgendpoint 203.0.113.10 51820\n\t\ttx: 123456, rx: 654321\n\t\tlast handshake: 12 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgaip 10.88.0.0/16\n\twgendpoint 1.2.3.4 99\n' > "$R/samples/sample.txt"

  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51820\n\twgpubkey zzD1Ohm0tRlkBBtVhmMWd4ncMNp9EWKkx9zU3A9XC3Q=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 25 (sec)\n\t\twgendpoint 203.0.113.10 51820\n\t\ttx: 999, rx: 1\n\t\tlast handshake: 3 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgaip 10.88.0.0/16\n\twgendpoint 1.2.3.4 99\n' > "$R/samples/jitter.txt"

  #  CRLF + a final lone CR (the .lines() terminator rules)
  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\r\n\tindex 16 priority 0 llprio 3\r\n\tgroups: wg\r\n\twgport 51820\r\n\twgpubkey zzD1Ohm0tRlkBBtVhmMWd4ncMNp9EWKkx9zU3A9XC3Q=\r\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\r\n\t\twgdescr: dc1 uplink\r\n\t\twgpsk (present)\r\n\t\twgpka 25 (sec)\r\n\t\twgendpoint 203.0.113.10 51820\r\n\t\twgaip 10.99.1.0/24\r\n\t\twgaip 10.99.2.7/32\r\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\r\n\t\twgaip 10.88.0.0/16\r\n\twgendpoint 1.2.3.4 99' > "$R/samples/crlf.txt"

  #  a duplicated wgpeer line (entry keeps existing; the detail
  #  lines RE-apply to the same peer -> duplicated aips)
  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\twgport 51820\n\twgpubkey zzD1Ohm0tRlkBBtVhmMWd4ncMNp9EWKkx9zU3A9XC3Q=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgaip 10.99.1.0/24\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgaip 10.99.2.7/32\n' > "$R/samples/dup.txt"

  #  unparseable numbers ignored; a leading + accepted
  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\twgport zzz\n\twgpubkey zzD1Ohm0tRlkBBtVhmMWd4ncMNp9EWKkx9zU3A9XC3Q=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgpka x (sec)\n\t\twgaip 10.99.1.0/24\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgpka +25 (sec)\n\t\twgaip 10.88.0.0/16\n' > "$R/samples/badpka.txt"

  #  the live variants (clean == the main config exactly)
  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51820\n\twgpubkey hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 25 (sec)\n\t\twgendpoint 203.0.113.10 51820\n\t\ttx: 123456, rx: 654321\n\t\tlast handshake: 12 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgaip 10.88.0.0/16\n' > "$R/live/clean.txt"

  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51820\n\twgpubkey zzD1Ohm0tRlkBBtVhmMWd4ncMNp9EWKkx9zU3A9XC3Q=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 25 (sec)\n\t\twgendpoint 203.0.113.10 51820\n\t\ttx: 123456, rx: 654321\n\t\tlast handshake: 12 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgaip 10.88.0.0/16\n' > "$R/live/keydiff.txt"

  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51821\n\twgpubkey hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 25 (sec)\n\t\twgendpoint 203.0.113.10 51820\n\t\ttx: 123456, rx: 654321\n\t\tlast handshake: 12 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgaip 10.88.0.0/16\n' > "$R/live/portdiff.txt"

  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgpubkey hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 25 (sec)\n\t\twgendpoint 203.0.113.10 51820\n\t\ttx: 123456, rx: 654321\n\t\tlast handshake: 12 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgaip 10.88.0.0/16\n' > "$R/live/noport.txt"

  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51820\n\twgpubkey hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 30 (sec)\n\t\twgendpoint 203.0.113.10 51820\n\t\ttx: 123456, rx: 654321\n\t\tlast handshake: 12 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgaip 10.88.0.0/16\n' > "$R/live/pkachange.txt"

  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51820\n\twgpubkey hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 25 (sec)\n\t\twgendpoint 203.0.113.10 51820\n\t\ttx: 123456, rx: 654321\n\t\tlast handshake: 12 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n' > "$R/live/misspeer.txt"

  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51820\n\twgpubkey hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 25 (sec)\n\t\twgendpoint 203.0.113.10 51820\n\t\ttx: 123456, rx: 654321\n\t\tlast handshake: 12 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgaip 10.88.0.0/16\n\twgpeer 3mbmp7C0bOhow5XgYvjq0kM0y6g6Cxq3ePnclVfZ4mA=\n\t\twgaip 10.77.0.0/16\n' > "$R/live/extrap.txt"

  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51820\n\twgpubkey hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\n\t\twgdescr: dc1 uplink\n\t\twgpsk (present)\n\t\twgpka 25 (sec)\n\t\twgendpoint upstream.example.org 51820\n\t\ttx: 123456, rx: 654321\n\t\tlast handshake: 12 seconds ago\n\t\twgaip 10.99.1.0/24\n\t\twgaip 10.99.2.7/32\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgaip 10.88.0.0/16\n' > "$R/live/hostname.txt"

  #  diverged: key mismatch + port mismatch + p1 missing + p2 changed
  printf 'wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n\tindex 16 priority 0 llprio 3\n\tgroups: wg\n\twgport 51821\n\twgpubkey zzD1Ohm0tRlkBBtVhmMWd4ncMNp9EWKkx9zU3A9XC3Q=\n\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=\n\t\twgendpoint unable to print\n\t\twgpka 15 (sec)\n\t\twgaip 10.88.0.0/16\n' > "$R/live/diverged.txt"
}

OROOT=/tmp/omnid-wg-oracle
AROOT=/tmp/omnid-wg-ada
rm -rf "$OROOT" "$AROOT"
seed_tree "$OROOT"
seed_tree "$AROOT"

#  the secret fixtures (the real secret-store paths; the driver
#  seeds, both sides only READ)
SEC=/var/omnid/secrets
mkdir -p "$SEC"
printf 'dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n' > "$SEC/omnid-wg-privfile"
printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' > "$SEC/omnid-wg-pskfile"
rm -f "$SEC/omnid-wg-miss"

python3 "$T/../../tools/golden_oracle.py" sys_oracle wg "$OROOT" \
  > "$OUT/oracle-wg.txt" 2> "$OUT/oracle-wg.err"
"$A/bin/w4_wg_test" "$AROOT" \
  > "$OUT/ada-wg.txt" 2> "$OUT/ada-wg.err"

#  the fixtures are done being read either way
rm -f "$SEC"/omnid-wg-*

if [ ! -s "$OUT/oracle-wg.txt" ] || [ ! -s "$OUT/ada-wg.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-wg.err" "$OUT/ada-wg.err"
  exit 1
fi

#  the RFC 7748 6.1 KAT: both transcripts must carry Alice's
#  published public key
for f in "$OUT/oracle-wg.txt" "$OUT/ada-wg.txt"; do
  if ! grep -q 'hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=' "$f"; then
    echo "FAIL X25519 KAT missing in $f"
    exit 1
  fi
done

if diff -u "$OUT/oracle-wg.txt" "$OUT/ada-wg.txt" \
     > "$OUT/diff-wg.txt"; then
  L=$(wc -l < "$OUT/ada-wg.txt" | tr -d ' ')
  echo "PASS parity [wg] ($L lines; RFC 7748 KAT asserted)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  if python3 "$T/security_wg_parity.py" \
       "$OUT/oracle-wg.txt" "$OUT/ada-wg.txt" "$OUT/diff-wg.txt"; then
    L=$(wc -l < "$OUT/ada-wg.txt" | tr -d ' ')
    echo "PASS parity [wg] ($L lines + intentional PSK-reapply security divergence)"
    rm -rf "$OROOT" "$AROOT"
    exit 0
  fi
  echo "FAIL parity [wg] — see $OUT/diff-wg.txt"
  head -60 "$OUT/diff-wg.txt"
  exit 1
fi
