#!/usr/bin/env python3
"""Live command-syntax verification on the dedicated omnid OpenBSD lab.

This test commits a candidate containing unique test interfaces and restores
the original committed blob in all normal/exception paths.  Do not run it on a
production router or concurrently with another operator/test workload.
"""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

OMNID = "/usr/local/bin/omnid"
COMMITTED = Path("/var/omnid/committed.conf")
ARTIFACTS = Path("/var/omnid/artifacts")
TEST_MARKERS = (
    "lo64",
    "vether64",
    "vether62",
    "vether63",
    "wg61",
    "wg62",
    "10.64.1.0/24",
    "10.64.2.5/32",
    "10.64.3.0/24",
)
SECRET_NAMES = ("syntax-live-wg-private", "syntax-live-wg-psk", "syntax-live-wlan")

results = []


def run(args, input_text=None, timeout=90):
    return subprocess.run(
        args,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def output(args):
    result = run(args)
    if result.returncode != 0:
        raise RuntimeError(
            "command failed: " + " ".join(args) + "\n" + result.stdout + result.stderr
        )
    return result.stdout


def check(name, condition, detail=""):
    results.append((name, bool(condition)))
    print(("PASS " if condition else "FAIL ") + name)
    if not condition and detail:
        print(detail)


def random_key():
    return output(["openssl", "rand", "-base64", "32"]).strip()


def main():
    if os.geteuid() != 0:
        raise RuntimeError("run as root on the dedicated OpenBSD lab")
    baseline_status = ""
    for _ in range(40):
        baseline = run([OMNID, "status"])
        baseline_status = baseline.stdout + baseline.stderr
        audit = run([OMNID, "audit", "--quiet"])
        if (
            baseline.returncode == 0
            and audit.returncode == 0
            and "candidate differs: false" in baseline_status
            and "live == committed: true" in baseline_status
        ):
            break
        time.sleep(0.25)
    else:
        raise RuntimeError("baseline did not become clean; refusing to run")

    original = COMMITTED.read_bytes()
    original_hash = hashlib.sha256(original).hexdigest()
    for marker in TEST_MARKERS:
        if marker.encode() in original:
            raise RuntimeError(
                f"test marker {marker!r} already exists in committed config"
            )
    for name in SECRET_NAMES:
        if Path("/var/omnid/secrets", name).exists():
            raise RuntimeError(f"test secret {name} already exists")
    for name in ("lo64", "vether64", "vether62", "vether63", "wg61", "wg62"):
        present = run(["ifconfig", name])
        if present.returncode == 0:
            raise RuntimeError(f"test interface {name} already exists")

    work = Path(tempfile.mkdtemp(prefix="omnid-command-syntax-", dir="/var/omnid/tmp"))
    work.chmod(0o700)
    snapshot = work / "committed.conf"
    snapshot.write_bytes(original)
    snapshot.chmod(0o600)
    candidate = work / "candidate.toml"
    installed_secrets = []
    committed_test = False

    priv1, peer1, peer2, psk1 = (random_key() for _ in range(4))
    file_private, file_psk = random_key(), random_key()
    secret_values = {
        "syntax-live-wg-private": file_private,
        "syntax-live-wg-psk": file_psk,
        "syntax-live-wlan": "SyntaxFilePassphrase",
    }

    addition = r"""
# omnid command-syntax live audit; unique test-owned sections only
[interfaces.lo64]
ips = ["127.0.64.1/32"]
description = "syntax live lo64"
up = true
strict = true
create = true
dhcp = false

[interfaces.vether64]
ips = ["10.64.0.1/24"]
description = "syntax live vether64"
mtu = 1400
up = true
strict = false
create = true

[interfaces.vether62]
create = true
up = false

[interfaces.vether62.wireless]
nwid = "SyntaxLiveAP"
wpakey = "SyntaxLivePassphrase"
chan = 6
mode = "11n"
hostap = true

[interfaces.vether63]
create = true
up = false

[interfaces.vether63.wireless]
nwid = "SyntaxFileAP"
wpakey_file = "/var/omnid/secrets/syntax-live-wlan"
chan = 1
hostap = false

[interfaces.wg61]
ips = ["10.61.9.1/24"]
create = true
up = true

[wireguard.wg61]
private_key = "@@PRIV1@@"
listen_port = 51861
strict = true

[[wireguard.wg61.peers]]
public_key = "@@PEER1@@"
allowed_ips = ["10.61.1.0/24", "10.61.2.7/32"]
endpoint = "203.0.113.10:51861"
preshared_key = "@@PSK1@@"
persistent_keepalive = 25
description = "syntax live embedded peer"

[[wireguard.wg61.peers]]
public_key = "@@PEER2@@"
allowed_ips = ["10.61.3.0/24"]

[interfaces.wg62]
ips = ["10.62.9.1/24"]
create = true
up = true

[wireguard.wg62]
private_key_file = "/var/omnid/secrets/syntax-live-wg-private"
listen_port = 51862
strict = false

[[wireguard.wg62.peers]]
public_key = "@@PEER2@@"
allowed_ips = ["10.62.1.0/24"]
endpoint = "198.51.100.20:51862"
preshared_key_file = "/var/omnid/secrets/syntax-live-wg-psk"
persistent_keepalive = 1
description = "syntax live file peer"

[routing.static."10.64.1.0/24"]
gateway = "127.0.64.1"

[routing.static."10.64.2.5/32"]
gateway = "127.0.64.1"

[routing.static."10.64.3.0/24"]
interface = "vether64"
"""
    addition = (
        addition.replace("@@PRIV1@@", priv1)
        .replace("@@PEER1@@", peer1)
        .replace("@@PEER2@@", peer2)
        .replace("@@PSK1@@", psk1)
    )
    candidate.write_bytes(original + addition.encode())
    candidate.chmod(0o600)

    try:
        for name, value in secret_values.items():
            result = run([OMNID, "secret", "set", name], value)
            if result.returncode != 0:
                raise RuntimeError(f"could not seed {name}: {result.stderr}")
            installed_secrets.append(name)

        loaded = run([OMNID, "load", str(candidate)])
        if loaded.returncode != 0:
            raise RuntimeError(
                "candidate load failed:\n" + loaded.stdout + loaded.stderr
            )
        checked = run([OMNID, "check"])
        if checked.returncode != 0:
            raise RuntimeError(
                "candidate check failed:\n" + checked.stdout + checked.stderr
            )
        committed = run(
            [OMNID, "commit", "--comment", "command syntax live audit"], timeout=180
        )
        committed_test = committed.returncode == 0
        check(
            "live candidate commits",
            committed_test,
            committed.stdout + committed.stderr,
        )
        if not committed_test:
            raise RuntimeError("live candidate commit failed")

        lo64 = output(["ifconfig", "lo64"])
        check(
            "interface address and description syntax",
            "127.0.64.1" in lo64 and "syntax live lo64" in lo64,
            lo64,
        )
        vether64 = output(["ifconfig", "vether64"])
        check("interface MTU syntax", "1400" in vether64, vether64)

        wg61 = output(["ifconfig", "wg61"])
        check("WireGuard listen port", "wgport 51861" in wg61, wg61)
        check(
            "WireGuard peer and embedded PSK",
            "wgpeer " + peer1 in wg61 and "wgpsk (present)" in wg61,
        )
        check(
            "WireGuard allowed IPs",
            "wgaip 10.61.1.0/24" in wg61 and "wgaip 10.61.2.7/32" in wg61,
        )
        check(
            "WireGuard endpoint and keepalive",
            "wgendpoint 203.0.113.10 51861" in wg61 and "wgpka 25 (sec)" in wg61,
        )
        check("WireGuard peer description", "syntax live embedded peer" in wg61)

        wg62 = output(["ifconfig", "wg62"])
        expected_public = run(["wg", "pubkey"], file_private).stdout.strip()
        check(
            "WireGuard secret-file private key", "wgpubkey " + expected_public in wg62
        )
        check(
            "WireGuard secret-file PSK and peer fields",
            "wgpsk (present)" in wg62
            and "wgpka 1 (sec)" in wg62
            and "wgendpoint 198.51.100.20 51862" in wg62
            and "syntax live file peer" in wg62,
        )

        gateway_route = output(["route", "-n", "get", "-net", "10.64.1.0/24"])
        host_route = output(["route", "-n", "get", "-host", "10.64.2.5"])
        iface_route = output(["route", "-n", "get", "-net", "10.64.3.0/24"])
        check(
            "gateway and /32 route syntax",
            "gateway: 127.0.64.1" in gateway_route
            and "gateway: 127.0.64.1" in host_route,
        )
        check(
            "interface route syntax",
            "interface: vether64" in iface_route
            and "if address: 10.64.0.1" in iface_route,
        )

        wireless62 = (ARTIFACTS / "hostname.vether62").read_text()
        wireless63 = (ARTIFACTS / "hostname.vether63").read_text()
        check(
            "embedded wireless artifact exact syntax",
            "nwid SyntaxLiveAP wpakey SyntaxLivePassphrase chan 6 "
            "media autoselect mode 11n mediaopt hostap up" in wireless62,
            wireless62,
        )
        check(
            "file-backed wireless artifact exact syntax",
            "nwid SyntaxFileAP wpakey SyntaxFilePassphrase chan 1 "
            "media autoselect up" in wireless63,
            wireless63,
        )
        check(
            "wireless artifacts are root-only",
            (ARTIFACTS / "hostname.vether62").stat().st_mode & 0o777 == 0o600
            and (ARTIFACTS / "hostname.vether63").stat().st_mode & 0o777 == 0o600,
        )

        # Seed foreign live state; strict=true must make each list authoritative.
        output(["ifconfig", "lo64", "inet", "127.0.64.99/32", "alias"])
        foreign_peer = random_key()
        output(
            ["wg", "set", "wg61", "peer", foreign_peer, "allowed-ips", "10.64.99.0/24"]
        )
        repaired = run([OMNID, "audit", "--fix"], timeout=180)
        check(
            "strict-mode repair command",
            repaired.returncode == 0,
            repaired.stdout + repaired.stderr,
        )
        lo64_after = output(["ifconfig", "lo64"])
        wg61_after = output(["wg", "show", "wg61"])
        check(
            "strict interface removes a foreign alias",
            "127.0.64.99" not in lo64_after,
            lo64_after,
        )
        check("strict WireGuard removes a foreign peer", foreign_peer not in wg61_after)

        final_audit = run([OMNID, "audit", "--quiet"])
        final_status = output([OMNID, "status"])
        check(
            "live state converges and audits clean",
            final_audit.returncode == 0
            and "candidate differs: false" in final_status
            and "live == committed: true" in final_status,
            final_audit.stdout + final_audit.stderr + final_status,
        )
        return 0 if all(ok for _, ok in results) else 1

    finally:
        # Always restore through the transaction path, including after a
        # failed assertion or a failed commit.
        restored = run([OMNID, "load", str(snapshot)])
        restore_commit = run(
            [OMNID, "commit", "--comment", "command syntax audit restore"], timeout=180
        )
        run([OMNID, "audit", "--fix"], timeout=180)
        status = run([OMNID, "status"])
        restored_hash = hashlib.sha256(COMMITTED.read_bytes()).hexdigest()
        clean = (
            restored.returncode == 0
            and restore_commit.returncode == 0
            and status.returncode == 0
            and restored_hash == original_hash
            and "candidate differs: false" in status.stdout
            and "live == committed: true" in status.stdout
        )
        for name in reversed(installed_secrets):
            run([OMNID, "secret", "rm", name])
        # Empty wireless artifacts are managed-subset teardown state.  They
        # participate in the recorded state hash and must not be deleted after
        # the restore commit; doing so creates running_drift immediately.
        shutil.rmtree(work, ignore_errors=True)
        print("restore:", "clean" if clean else "FAILED")
        if not clean:
            print(status.stdout + status.stderr)
            raise RuntimeError("failed to restore the original committed blob")


if __name__ == "__main__":
    sys.exit(main())
