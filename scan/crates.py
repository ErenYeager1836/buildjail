#!/usr/bin/env python3
"""Build the most-downloaded crates with and without buildjail.

For each crate: create a throwaway project that depends on it (default
features), fetch its dependencies outside the jail, then run
`cargo build --offline` twice:

* baseline: plain Cargo;
* jailed:   `buildjail run --cargo --audit`, the default policy, no grants.

Both builds share one target directory per side, so common dependencies are
built once per side. Each build script and proc macro therefore runs in the
jail once, attributed to the first top crate that pulled it in.

Writes one JSON line per crate to OUT (append; rerun resumes). Python 3.11+,
standard library only.

    python3 scan/crates.py --top 200 --out scan/results/crates.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

UA = "buildjail-scan (https://github.com/ErenYeager1836/buildjail)"


def top_crates(n: int) -> list[dict]:
    out: list[dict] = []
    page = 1
    while len(out) < n:
        url = f"https://crates.io/api/v1/crates?sort=downloads&per_page=100&page={page}"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.load(r)
        crates = data["crates"]
        if not crates:
            break
        for c in crates:
            version = c.get("max_stable_version") or c["max_version"]
            out.append({"name": c["name"], "version": version, "downloads": c["downloads"]})
        page += 1
        time.sleep(1)  # crates.io asks for at most one request per second
    return out[:n]


def cargo_json(stdout: str) -> tuple[list[str], list[str]]:
    """Packages whose build script ran, and proc-macro crates compiled."""
    scripts, macros = set(), set()
    for line in stdout.splitlines():
        try:
            m = json.loads(line)
        except json.JSONDecodeError:
            continue
        reason = m.get("reason")
        pid = m.get("package_id", "")
        # "registry+https://...#name@1.2.3" or "name 1.2.3 (registry+...)"
        name = pid.split("#")[-1].split("@")[0] if "#" in pid else pid.split(" ")[0]
        if reason == "build-script-executed":
            scripts.add(name)
        elif reason == "compiler-artifact" and "proc-macro" in m.get("target", {}).get("kind", []):
            macros.add(name)
    return sorted(scripts), sorted(macros)


def errors(stdout: str, limit: int = 6) -> list[str]:
    msgs = []
    for line in stdout.splitlines():
        try:
            m = json.loads(line)
        except json.JSONDecodeError:
            continue
        if m.get("reason") == "compiler-message" and m["message"].get("level") == "error":
            msgs.append(m["message"].get("rendered", "")[:1500])
    return msgs[:limit]


def run(cmd: list[str], cwd: Path, env: dict, timeout: int) -> tuple[str, int | None, float, str, str]:
    t = time.monotonic()
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
        status = "ok" if p.returncode == 0 else "fail"
        return status, p.returncode, time.monotonic() - t, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        return "timeout", None, time.monotonic() - t, out, ""


def scan_one(c: dict, work: Path, jail: str, timeout: int) -> dict:
    proj = work / "projects" / c["name"]
    shutil.rmtree(proj, ignore_errors=True)
    (proj / "src").mkdir(parents=True)
    (proj / "Cargo.toml").write_text(
        f'[package]\nname = "scan-{c["name"]}"\nversion = "0.0.0"\nedition = "2021"\n'
        f'publish = false\n\n[dependencies]\n"{c["name"]}" = "={c["version"]}"\n\n[workspace]\n'
    )
    (proj / "src" / "lib.rs").write_text("")
    env = dict(os.environ)
    res: dict = dict(c)
    st, _, _, _, err = run(["cargo", "fetch", "--quiet"], proj, env, timeout)
    if st != "ok":
        res.update(result="fetch-failed", detail=err[-1500:])
        return res

    base_env = dict(env, CARGO_TARGET_DIR=str(work / "target-baseline"))
    b = run(["cargo", "build", "--offline", "--message-format=json"], proj, base_env, timeout)
    res["baseline"] = {"status": b[0], "seconds": round(b[2], 1)}
    if b[0] != "ok":
        res.update(result="baseline-failed", detail=(errors(b[3]) or [b[4][-1500:]]))
        return res

    audit = proj / "audit.json"
    jail_env = dict(env, CARGO_TARGET_DIR=str(work / "target-jail"))
    cmd = [jail, "run", "--cargo", "--audit", str(audit), "--",
           "cargo", "build", "--offline", "--message-format=json"]
    j = run(cmd, proj, jail_env, timeout)
    scripts, macros = cargo_json(j[3])
    res["jailed"] = {"status": j[0], "seconds": round(j[2], 1), "exit": j[1]}
    res["build_scripts"] = scripts
    res["proc_macros"] = macros
    try:
        log = json.loads(audit.read_text())
        res["refused"] = log["refused"]
        res["calls_seen"] = log["calls_seen"]
    except (OSError, ValueError):
        res["refused"] = []
    res["result"] = "ok" if j[0] == "ok" else "jail-failed"
    if j[0] != "ok":
        res["detail"] = errors(j[3]) or [j[4][-1500:]]
    shutil.rmtree(proj / "target", ignore_errors=True)
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--top", type=int, default=200)
    ap.add_argument("--skip", type=int, default=0, help="start at this rank (for sharding)")
    ap.add_argument("--out", type=Path, default=Path("scan/results/crates.jsonl"))
    ap.add_argument("--work", type=Path, default=Path("/tmp/buildjail-scan/crates"))
    ap.add_argument("--buildjail", default=shutil.which("buildjail") or "buildjail")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()

    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.work.mkdir(parents=True, exist_ok=True)
    done = set()
    if a.out.exists():
        done = {json.loads(l)["name"] for l in a.out.read_text().splitlines() if l.strip()}
    crates = top_crates(a.top)[a.skip:]
    for rank, c in enumerate(crates, start=a.skip + 1):
        if c["name"] in done:
            continue
        c["rank"] = rank
        r = scan_one(c, a.work, a.buildjail, a.timeout)
        with a.out.open("a") as f:
            f.write(json.dumps(r) + "\n")
        n = len(r.get("refused", []))
        print(f"{rank:4} {c['name']:<32} {r['result']:<16} refused={n}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
