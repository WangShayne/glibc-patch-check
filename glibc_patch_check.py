#!/usr/bin/env python3
"""Check a small Linux fleet's glibc versions against a user-supplied advisory.

Stdlib only. The tool never invents fixed versions: you copy them from your
distro's security advisory into an advisory JSON file, and this tool compares
your inventory against that table.

Exit codes: 0 = all patched, 2 = at least one host below the fixed version,
3 = no vulnerable host but at least one host could not be judged (unknown).
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


def parse_version(text):
    """'2.36-9+deb12u7' -> (2, 36, 9, 12, 7); non-numeric noise is dropped."""
    if text is None:
        return ()
    return tuple(int(n) for n in re.findall(r"\d+", str(text)))


def compare_versions(a, b):
    """Return -1/0/1. Shorter tuples are zero-padded: 2.36 == 2.36.0."""
    ta, tb = parse_version(a), parse_version(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def parse_os_release(text):
    data = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        data[key.strip()] = value.strip().strip('"').strip("'")
    return data


def parse_ldd_version(text):
    """Extract the glibc version from `ldd --version` output."""
    m = re.search(r"(?:glibc|GNU libc)[^\d]*(\d+\.\d+(?:\.\d+)?)", text, re.I)
    if m:
        return m.group(1)
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)\s*$", text.splitlines()[0]) if text else None
    return m.group(1) if m else None


def collect_local(hostname=None):
    osr = {}
    p = Path("/etc/os-release")
    if p.exists():
        osr = parse_os_release(p.read_text(errors="replace"))
    glibc = None
    try:
        out = subprocess.run(["ldd", "--version"], capture_output=True,
                             text=True, timeout=5)
        glibc = parse_ldd_version(out.stdout + out.stderr)
    except (OSError, subprocess.TimeoutExpired):
        pass
    import socket
    return {
        "host": hostname or socket.gethostname(),
        "distro": osr.get("ID", "unknown"),
        "release": osr.get("VERSION_ID", "unknown"),
        "glibc_version": glibc,
    }


def evaluate(inventory, advisory):
    """inventory: list of host dicts. advisory: {cve, fixed: {key: version}}.

    Fixed-version keys are 'distro-release' (e.g. 'debian-12') or bare
    'distro' as a fallback. Hosts with no matching key or no glibc version
    are 'unknown' — never silently treated as safe.
    """
    fixed = advisory.get("fixed", {})
    rows = []
    for host in inventory:
        distro = str(host.get("distro", "unknown")).lower()
        release = str(host.get("release", "unknown"))
        key = f"{distro}-{release}"
        fixed_version = fixed.get(key, fixed.get(distro))
        version = host.get("glibc_version")
        if not version or fixed_version is None:
            status = "unknown"
        elif compare_versions(version, fixed_version) < 0:
            status = "vulnerable"
        else:
            status = "patched"
        rows.append({
            "host": host.get("host", "?"),
            "distro": distro,
            "release": release,
            "glibc_version": version,
            "fixed_version": fixed_version,
            "status": status,
        })
    summary = {s: sum(1 for r in rows if r["status"] == s)
               for s in ("patched", "vulnerable", "unknown")}
    return {"cve": advisory.get("cve", "unspecified"),
            "summary": summary, "hosts": rows}


def render_markdown(report):
    s = report["summary"]
    lines = [
        f"# glibc patch check — {report['cve']}",
        "",
        f"Patched: **{s['patched']}** · Vulnerable: **{s['vulnerable']}** · "
        f"Unknown (needs manual check): **{s['unknown']}**",
        "",
        "| Host | Distro | glibc | Fixed in | Status |",
        "|---|---|---|---|---|",
    ]
    icon = {"patched": "✅ patched", "vulnerable": "🔴 vulnerable",
            "unknown": "⚠️ unknown"}
    for r in report["hosts"]:
        lines.append(
            f"| {r['host']} | {r['distro']} {r['release']} | "
            f"{r['glibc_version'] or '—'} | {r['fixed_version'] or '—'} | "
            f"{icon[r['status']]} |")
    lines += ["",
              "Unknown means the advisory table has no entry for that "
              "distro/release or the glibc version was not collected. "
              "It does **not** mean safe — check the distro advisory by hand.",
              ""]
    return "\n".join(lines)


def exit_code(report):
    if report["summary"]["vulnerable"]:
        return 2
    if report["summary"]["unknown"]:
        return 3
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="print this machine as one inventory row")
    c.add_argument("--host", default=None)
    k = sub.add_parser("check", help="compare inventory against advisory")
    k.add_argument("--inventory", required=True)
    k.add_argument("--advisory", required=True)
    k.add_argument("--allow-example-advisory", action="store_true",
                   help="allow an advisory marked is_example (demos/tests)")
    k.add_argument("--out-md")
    k.add_argument("--out-json")
    args = ap.parse_args(argv)

    if args.cmd == "collect":
        print(json.dumps([collect_local(args.host)], indent=2))
        return 0

    inventory = json.loads(Path(args.inventory).read_text())
    if isinstance(inventory, dict):
        inventory = inventory.get("hosts", [])
    advisory = json.loads(Path(args.advisory).read_text())
    if not isinstance(inventory, list) or not inventory:
        print("inventory is empty or not a list", file=sys.stderr)
        return 1
    if not advisory.get("fixed"):
        print("advisory has no 'fixed' table — copy fixed versions from "
              "your distro security advisory first", file=sys.stderr)
        return 1
    if advisory.get("is_example") and not args.allow_example_advisory:
        print("advisory is marked is_example — refusing to judge real hosts "
              "against example data (pass --allow-example-advisory for demos)",
              file=sys.stderr)
        return 1
    report = evaluate(inventory, advisory)
    report["advisory_sha256"] = hashlib.sha256(
        json.dumps(advisory, sort_keys=True).encode()).hexdigest()
    md = render_markdown(report)
    if args.out_md:
        Path(args.out_md).write_text(md)
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n")
    print(md)
    return exit_code(report)


if __name__ == "__main__":
    sys.exit(main())
