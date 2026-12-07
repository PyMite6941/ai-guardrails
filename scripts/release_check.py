#!/usr/bin/env python3
"""Decide whether the package changed since the version on npm, and which version to publish next.

    python3 scripts/release_check.py            # prints changed=true|false and version=X.Y.Z

Packs this checkout (npm pack) and the latest published version, then compares every file. package.json
is compared without its "version" field, so a version bump alone is not a change. When something
differs, the next version is the latest published patch + 1 (or package.json's version if it is higher).
Writes the same key=value lines to $GITHUB_OUTPUT when it is set. Stdlib only.

Fails (exit 1) when npm cannot be read: better no release than a release decided on missing data.
"""
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NPM = "npm.cmd" if os.name == "nt" else "npm"


def run(*args, cwd=ROOT):
    return subprocess.run([NPM, *args], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


def contents(tgz: Path) -> dict:
    out = {}
    with tarfile.open(tgz) as t:
        for m in t.getmembers():
            if not m.isfile():
                continue
            data = t.extractfile(m).read()
            name = m.name.split("/", 1)[1]
            if name == "package.json":
                pkg = json.loads(data)
                pkg.pop("version", None)
                data = json.dumps(pkg, sort_keys=True).encode()
            out[name] = hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
    return out


def vkey(v: str):
    return tuple(int(x) for x in v.split("-")[0].split("."))


def main():
    name = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["name"]
    local_version = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["version"]
    # --against X.Y.Z compares with that version instead of "latest" (for testing the check itself).
    latest = sys.argv[sys.argv.index("--against") + 1] if "--against" in sys.argv else run("view", name, "dist-tags.latest")
    with tempfile.TemporaryDirectory() as d:
        mine = Path(d) / "mine"
        theirs = Path(d) / "theirs"
        mine.mkdir()
        theirs.mkdir()
        run("pack", "--silent", "--pack-destination", str(mine))
        run("pack", "--silent", f"{name}@{latest}", cwd=theirs)
        a = contents(next(mine.glob("*.tgz")))
        b = contents(next(theirs.glob("*.tgz")))
    changed = sorted(f for f in a.keys() | b.keys() if a.get(f) != b.get(f))
    major, minor, patch = vkey(latest)
    nxt = f"{major}.{minor}.{patch + 1}"
    if vkey(local_version) > vkey(nxt):
        nxt = local_version
    lines = [f"changed={'true' if changed else 'false'}", f"version={nxt if changed else latest}",
             f"latest={latest}"]
    for f in changed[:20]:
        print(f"  differs: {f}", file=sys.stderr)
    print("\n".join(lines))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as e:
        sys.exit(f"npm failed: {' '.join(e.cmd)}\n{e.stderr[-500:]}")
