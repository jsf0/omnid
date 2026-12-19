"""Check the *compiled* dependencies of the shipped Ada mains (no GNAT LSP needed)."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAINS = ("omnidd", "omnid_main", "omnid_control")
PUBLIC = {"omnid.boundary", "omnid.boundary.ifconfig", "omnid.boundary.ifconfig.replies"}
# Baseline from 2cfd595. Delete an exception when the last caller migrates;
# stale entries are errors. Never add an exception for a new boundary child.
LEGACY = {
    "abiio": "abi", "bgpd": "valid", "cfg": "model net valid", "controlsrv": "auth control",
    "dhcpd": "net", "iface": "net valid", "iked": "valid", "privsep": "model net valid",
    "store": "valid", "sys": "abi sha256", "txn": "redact", "wg": "model net valid",
}
EXCEPTIONS = {("omnid." + a, "omnid." + b) for a, vals in LEGACY.items() for b in vals.split()}
DIRECT = re.compile(r"^[WY]\s+([\w.]+)%[bs]\b", re.MULTILINE | re.IGNORECASE)
UNIT = re.compile(r"^U\s+([\w.]+)%[bs]\b", re.MULTILINE | re.IGNORECASE)


def forbidden(consumer: str, provider: str, core: set[str]) -> bool:
    if provider == "omnid":
        return False
    if consumer in core:
        # Only the pure Interfaces scalar types, other SPARK units, or their parent.
        return provider not in core and provider != "interfaces"
    if provider.startswith("omnid.boundary.") or provider == "omnid.boundary":
        return provider not in PUBLIC
    return provider in core and (consumer, provider) not in EXCEPTIONS


def bad_interface_arms(source: str) -> list[str]:
    # ALI edges alone cannot detect a new raw call in a grandfathered unit.
    # Pin only the two migrated case arms. Remove Ada comments without
    # mistaking a double dash in a quoted literal for the start of a comment.
    source = re.sub(r'"(?:[^"\n]|"")*"|--[^\n]*',
                    lambda m: m[0] if m[0].startswith('"') else '', source).lower()
    words = re.sub(r"\s+", "", source)
    body = words.partition("functiondispatch(")[2].partition("enddispatch;")[0]
    expected = {
        "rq_ifshow": "returnrun_checked(if_boundary.show(u(r.iface)));",
        "rq_ifalias": "returnrun_checked(if_boundary.add_alias(u(r.iface),u(r.addr),r.prefix_len));",
    }
    problems = []
    for kind, action in expected.items():
        arms = body.split("when" + kind + "=>")
        if len(arms) != 2 or arms[1].partition("when")[0] != action:
            problems.append(f"{kind}: migrated dispatch arm does not exclusively submit its plan")
    return problems


def run(obj: Path, root: Path = ROOT) -> list[str]:
    core = {p.stem.replace("-", ".") for p in (root / "spark-core/src").glob("omnid-*.ads")}
    if not PUBLIC <= core or not {"omnid.net", "omnid.ladder"} <= core:
        raise ValueError("missing SPARK source inventory")
    seen: set[str] = set()
    edges: set[tuple[str, str]] = set()
    problems = bad_interface_arms((root / "ada/src/omnid-privsep.adb").read_text())
    todo = list(MAINS)
    while todo:
        unit = todo.pop()
        if unit in seen:
            continue
        seen.add(unit)
        data = (obj / (unit.replace(".", "-") + ".ali")).read_text(encoding="utf8", errors="replace")
        if unit not in {s.lower() for s in UNIT.findall(data)}:
            raise ValueError(f"mismatched or incomplete ALI for {unit}")
        for dep in {s.lower() for s in DIRECT.findall(data)}:
            if forbidden(unit, dep, core):
                problems.append(f"forbidden dependency: {unit} -> {dep}")
            if dep.startswith("omnid.") or dep == "omnid":
                edges.add((unit, dep))
                todo.append(dep)
    for unit, dep in sorted(EXCEPTIONS - edges):
        problems.append(f"remove stale exception: {unit} -> {dep}")
    for unit in ("omnid.ifconfig_exec", "omnid.boundary.ifconfig", "omnid.boundary.ifconfig.replies"):
        if unit not in seen:
            problems.append(f"release closure does not contain {unit}")
    return sorted(problems)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--obj", required=True, type=Path)
    try:
        problems = run(parser.parse_args().obj)
    except (OSError, ValueError) as error:
        print(f"boundary gate: {error}", file=sys.stderr)
        return 1
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"PASS release I/O dependency gate ({len(MAINS)} mains; {len(EXCEPTIONS)} legacy pairs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
