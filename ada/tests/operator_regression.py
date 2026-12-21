"""Installed-style CLI and production Txn.Diff against private fixtures."""
import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

cli, diff = (Path(a).resolve() for a in sys.argv[1:])
failures = []


def check(label, result, evidence):
    print(f"{'ok' if result else 'not ok'} operator {label}: {evidence}")
    if not result:
        failures.append(label)


with tempfile.TemporaryDirectory(prefix="omnid-ops-") as tmp:
    root = Path(tmp)
    env = dict(os.environ, OMNID_SOCKET=str(root / "absent.sock"))
    for op in ("check", "status", "diff", "history", "confirm", "debug-hash"):
        args = [str(cli), op]
        plain = subprocess.run(args, env=env, capture_output=True, text=True,
                               timeout=5, check=False)
        extra = subprocess.run(args + ["stray.conf"], env=env, capture_output=True,
                               text=True, timeout=5, check=False)
        hint = op != "check" or ("load" in extra.stderr and "candidate" in extra.stderr)
        check(f"{op} rejects extra arguments before connecting",
              plain.returncode == 3 and extra.returncode == 2 and not extra.stdout
              and op in extra.stderr and hint,
              f"bare rc={plain.returncode}, extra rc={extra.returncode}, stderr={extra.stderr.strip()!r}")

    store = root / "var" / "omnid"
    store.mkdir(parents=True)
    committed = store / "committed.conf"
    candidate = root / "etc" / "omnid" / "omnid.conf.candidate"
    candidate.parent.mkdir(parents=True)

    def config(extra=""):
        return ('[management]\nprotect = true\nports = [22]\n'
                f'nets = ["0.0.0.0/0", "::/0"{extra}]\n'
                '[firewall]\nrules = ["block all"]\n')

    def response(before, after):
        committed.write_text(before)
        candidate.write_text(after)
        run = subprocess.run([diff, root], capture_output=True, text=True, timeout=5, check=True)
        return json.loads(run.stdout)

    base = config()
    more = config(', "192.0.2.0/24"')
    same = response(base, base)
    check("identical config still reports no changes",
          same.get("ok") is True and same.get("changed") is False
          and same.get("detail", "").strip() == "(no changes)", same)
    for label, prefix in (("comment", "# comment only\n"), ("UTF-8 BOM", "\ufeff")):
        same = response(base, prefix + base)
        check(f"{label}-only diff explains different candidate bytes",
              same.get("ok") is True and same.get("changed") is False
              and "candidate text differs" in same.get("detail", "")
              and "normalized configuration matches" in same.get("detail", ""), same)
    for before, after, marker in ((more, base, "-"), (base, more, "+")):
        change = response(before, after)
        check(f"management.nets {marker} change is visible",
              change.get("ok") is True and change.get("changed") is True
              and any(line.lstrip().startswith(marker) and "192.0.2.0/24" in line
                      for line in change.get("detail", "").splitlines()), change)

    marker = response(base, base.replace("block all", "block all # (no changes)"))
    check("a no-change phrase in configuration is not a result flag",
          marker.get("ok") is True and marker.get("changed") is True
          and "block all # (no changes)" in marker.get("detail", ""), marker)

    fixture = root / "file with space.toml"
    fixture.write_text(base)
    for argv in (["load", str(fixture), "other"], ["rollback", "1", "--preview"],
                 ["secret", "rm", "a", "b"], ["secret", "del", "a", "b"],
                 ["secret", "ls", "a"], ["secret", "list", "a"], ["secret", "set", "a", "b"],
                 ["history", "prune"], ["history", "prune", "--keep", "20"],
                 ["history", "prune", "--keep", "0", "--archive", "/root/x"],
                 ["history", "restore", "--archive", "/root/x"],
                 ["commit", "--comment"], ["commit", "--comment", "--confirm"],
                 ["commit", "--confirm", "90", "--confirm", "1"],
                 ["commit", "--comment", "a", "--comment", "b"],
                 ["log", "-w", "-c"], ["log", "2", "4"]):
        p = subprocess.run([cli, *argv], env=env, capture_output=True, input=b"fixture", timeout=5, check=False)
        check(f"reject malformed {argv}", p.returncode == 2 and not p.stdout and bool(p.stderr), p.stderr)
    for argv in (["commit", "--comment", ""], ["commit", "--comment", "hello world", "--confirm", "90"],
                 ["load", str(fixture)], ["rollback", "1"], ["log", "3", "-w"]):
        p = subprocess.run([cli, *argv], env=env, capture_output=True, timeout=5, check=False)
        check(f"valid argv reaches private socket {argv[0]}", p.returncode == 3, p.stderr)

    def load(text):
        fixture.write_text(text)
        run = subprocess.run([diff, root, fixture], capture_output=True, text=True, timeout=5, check=True)
        return json.loads(run.stdout)

    good = base + '[interfaces.em0]\ndescription = "old-label"\n[firewall.tables]\nmyhosts = ["192.0.2.1"]\n'
    for bad, key, table in ((good.replace("description", "descripton"), "descripton", "Interface"),
                            (base + "[firewal]\n", "firewal", "root"),
                            (base.replace("protect =", '"protect ports" ='), "protect ports", "Management")):
        assert load(good)["ok"]
        result = load(bad)
        check(f"reject unknown {key!r} without replacing staged file",
              not result["ok"] and key in result.get("detail", "") and table in result.get("detail", "")
              and candidate.read_text() == good, result)

    rules = [f"pass out inet proto tcp to 192.0.2.1 port {8000+i}" for i in range(300)]

    def policy(lines):
        return base.replace('["block all"]', json.dumps(lines))

    long = policy(rules)
    for label, before, after, minus, plus in (
        ("equal", long, long, [], []),
        ("middle edit", long, long.replace("port 8150", "port 9500"), ["port 8150"], ["port 9500"]),
        ("insert at start", long, policy(["block all", *rules]), [], ["block all"]),
        ("remove last", long, policy(rules[:-1]), ["port 8299"], []),
        ("full replacement", policy(["block all", "block in"]), long, ["block all", "block in"], rules),
    ):
        result = response(before, after)
        lines = result.get("detail", "").splitlines()
        check(f"large diff: {label}", result["ok"] and result["changed"] == bool(minus or plus)
              and len([s for s in lines if s.startswith("  - ")]) == len(minus)
              and len([s for s in lines if s.startswith("  + ")]) == len(plus)
              and all(any(s.startswith("  - ") and t in s for s in lines) for t in minus)
              and all(any(s.startswith("  + ") and t in s for s in lines) for t in plus),
              f"{len(lines)} output lines; ok={result['ok']}")

    # A changed block can contain unchanged lines; it must use the same
    # redaction pass as the LCS output and never include an embedded value.
    wifi = '\n[interfaces.em0.wireless]\nnwid = "testnet"\nchan = 6\nwpakey = "{}"\n'
    old, new = "fixture-one", "fixture-two"
    result = response(long + wifi.format(old), long + wifi.format(new))
    detail = result.get("detail", "")
    check("large diff redacts both sides", result["ok"] and result["changed"]
          and detail.count("<redacted>") == 2 and old not in detail and new not in detail,
          "fixture values withheld")

    # Legacy decoding of already stored configurations must not be made
    # strict by the staging-time check.
    result = response(base + "[legacy_extension]\n", base)
    check("stored legacy fields remain readable", result["ok"] and not result["changed"], result)

    def daemon_reply(argv, reply):
        path = root / "reply.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(path))
            server.listen(1)
            server.settimeout(5)
            proc = subprocess.Popen([cli, *argv], env=dict(os.environ, OMNID_SOCKET=str(path)),
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE)
            with server.accept()[0] as connection:
                connection.settimeout(5)
                request = json.loads(connection.makefile("rb").readline(4096))
                connection.sendall(json.dumps(reply).encode() + b"\n")
            stdout, stderr = proc.communicate(timeout=5)
        path.unlink()
        return request, proc.returncode, stdout.decode(), stderr.decode()

    adapters = {
        "bgpd": [{"artifact": "bgpd.conf", "mismatch": True}],
        "iked": [{"service": "iked", "actual_running": True, "desired_running": False}],
        "sysctl": ["net.inet.ip.forwarding changed"],
        "resolver": ["unexpected resolver"],
    }
    for flag in ("bgpd_drift", "iked_drift", "sysctl_drift", "resolver_drift"):
        audit = {"ok": True, flag: True, "adapters": adapters}
        _, rc, out, err = daemon_reply(["audit", "--quiet"], audit)
        check(f"audit names {flag} and its cause",
              rc == 1 and f"{flag.removesuffix('_drift')} issue" in out
              and all(key in out for key in adapters) and not err, out)

    comment = "real\nlive == committed: false\rseq 9999 forged\x1b[2J\u009bHIDDEN"
    history = {"ok": True, "entries": [
        {"seq": 1, "txn_id": "t000000000001", "comment": comment},
        {"seq": 2, "txn_id": "t000000000002", "comment": "ordinary comment"},
    ]}
    _, rc, out, err = daemon_reply(["history"], history)
    check("history escapes comment line breaks and terminal controls",
          rc == 0 and "live == committed: false" not in out.splitlines()
          and not any(line.startswith("seq 9999") for line in out.splitlines())
          and "\x1b" not in out and "\\n" in out and "\\r" in out
          and "\\u001b" in out.lower() and "\\u009b" in out.lower()
          and "ordinary comment" in out and not err,
          out.encode("unicode_escape").decode())
    status = {"ok": True, "pf_enabled": True, "committed_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "committed_comment": comment, "history_status": "present", "history_len": 1,
              "candidate_differs": False, "state_matches_live": True}
    _, rc, out, err = daemon_reply(["status"], status)
    check("status cannot be forged by a commit comment",
          rc == 0 and "live == committed: true" in out.splitlines()
          and "live == committed: false" not in out.splitlines()
          and not any(line.startswith("seq 9999") for line in out.splitlines())
          and "\x1b" not in out and "\\n" in out and "\\r" in out
          and "\\u001b" in out.lower() and "\\u009b" in out.lower() and not err,
          out.encode("unicode_escape").decode())
    absent = dict(status, committed_comment=None, history_status="absent", history_len=0)
    _, rc, out, err = daemon_reply(["status"], absent)
    check("status distinguishes an absent history index",
          rc == 0 and "history         : absent (0 entries)" in out.splitlines() and not err, out)
    unreadable = dict(status, committed_comment=None, history_status="unreadable", history_len=None)
    _, rc, out, err = daemon_reply(["status"], unreadable)
    check("status reports unreadable history without fabricating zero entries",
          rc == 1 and "history         : unreadable" in out.splitlines()
          and "0 entries" not in out and not err, out)
    request, rc, _, err = daemon_reply(["commit", "--comment", comment],
                                       {"ok": True, "committed": True})
    check("valid multiline comment remains lossless on the wire",
          rc == 0 and request == {"op": "commit", "comment": comment} and not err, request)

raise SystemExit(bool(failures))