"""Check the *compiled* dependencies of the shipped Ada mains (no GNAT LSP needed)."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAINS = ("omnidd", "omnid_main", "omnid_control")
PUBLIC = {"omnid.boundary", "omnid.boundary.ifconfig", "omnid.boundary.ifconfig.replies", "omnid.boundary.fields",
          "omnid.boundary.abi", "omnid.boundary.digests", "omnid.boundary.disclosure",
          "omnid.boundary.text", "omnid.boundary.control", "omnid.boundary.transactions", "omnid.boundary.artifacts", "omnid.boundary.commands", "omnid.boundary.paths", "omnid.boundary.processes", "omnid.boundary.files", "omnid.boundary.observations", "omnid.boundary.public_output", "omnid.boundary.restore", "omnid.boundary.routes",
          "omnid.boundary.logs", "omnid.boundary.directory_entries", "omnid.boundary.wireguard",
          "omnid.boundary.pf", "omnid.boundary.public_values", "omnid.boundary.rpc_schema"}
# No grandfathered shell-to-core dependencies remain.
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
    return provider in core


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
    problems = bad_interface_arms((root / "ada/src/omnid-privsep.adb").read_text())
    for source in (root / "ada/src").glob("omnid-*.adb"):
        if source.name != "omnid-sys.adb" and re.search(r"(?:Sys|Omnid\.Sys)\.Read_File_Or_Default\s*\(", source.read_text()):
            problems.append(f"legacy fail-closed compatibility reader used in production: {source.name}")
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
                todo.append(dep)
    for unit in ("omnid.ifconfig_exec", "omnid.chown_exec", "omnid.history_admin", "omnid.boundary.ifconfig", "omnid.boundary.ifconfig.replies"):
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
    print(f"PASS release I/O dependency gate ({len(MAINS)} mains; zero direct shell-to-core dependencies)")
    return 0


if __name__ == "__main__":
    sys.exit(main())