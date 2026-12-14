#!/usr/bin/env python3
"""Build the most-downloaded PyPI packages' sdists with and without buildjail.

For each package with an sdist in its latest release: install its static
`[build-system].requires` into a fresh venv (outside the jail, from wheels),
then build a wheel twice with the same PEP 517 frontend:

* baseline: the frontend run directly;
* jailed:   `buildjail pep517 wheel --audit`, the default policy, no grants.

Writes one JSON line per package to OUT (append; rerun resumes). Python 3.11+,
standard library only, plus `uv` on PATH for creating venvs.

    python3 scan/pypi.py --top 300 --out scan/results/pypi.jsonl
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import urllib.request
import zipfile
from pathlib import Path

UA = "buildjail-scan (https://github.com/ErenYeager1836/buildjail)"
TOP_URL = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
DEFAULT_REQUIRES = ["setuptools>=40.8.0", "wheel"]

# Unpack an sdist and ask its backend for get_requires_for_build_wheel().
DYNAMIC_REQUIRES = r"""
import importlib, json, os, sys, sysconfig, tarfile, tomllib, zipfile
src = sys.argv[1]
work = os.path.join(os.environ["TMPDIR"], "src")
if src.endswith(".zip"):
    zipfile.ZipFile(src).extractall(work)
else:
    with tarfile.open(src) as t:
        t.extractall(work, filter="data")
entries = os.listdir(work)
if len(entries) == 1:
    work = os.path.join(work, entries[0])
os.chdir(work)
os.environ["PATH"] = sysconfig.get_path("scripts") + os.pathsep + os.environ.get("PATH", "")
cfg = {}
if os.path.exists("pyproject.toml"):
    with open("pyproject.toml", "rb") as f:
        cfg = tomllib.load(f).get("build-system", {})
for p in reversed(cfg.get("backend-path", [])):
    sys.path.insert(0, os.path.abspath(p))
mod, _, attr = cfg.get("build-backend", "setuptools.build_meta:__legacy__").partition(":")
obj = importlib.import_module(mod)
for part in filter(None, attr.split(".")):
    obj = getattr(obj, part)
hook = getattr(obj, "get_requires_for_build_wheel", None)
print(json.dumps(list(hook()) if hook else []))
"""


def get_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def download(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=300) as r, dest.open("wb") as f:
        shutil.copyfileobj(r, f)


def build_system(sdist: Path) -> dict:
    """[build-system] from the sdist's top-level pyproject.toml, without unpacking."""
    data = None
    if sdist.suffix == ".zip":
        with zipfile.ZipFile(sdist) as z:
            names = [n for n in z.namelist() if n.count("/") == 1 and n.endswith("/pyproject.toml")]
            if names:
                data = z.read(names[0])
    else:
        with tarfile.open(sdist) as t:
            for m in t.getmembers():
                if m.name.count("/") == 1 and m.name.endswith("/pyproject.toml") and m.isfile():
                    f = t.extractfile(m)
                    data = f.read() if f else None
                    break
    if data is None:
        return {}
    try:
        return tomllib.loads(data.decode()).get("build-system", {})
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return {}


def has_cargo_manifest(sdist: Path) -> bool:
    """Rust-backed (maturin, setuptools-rust): needs `--cargo-fetch`."""
    if sdist.suffix == ".zip":
        with zipfile.ZipFile(sdist) as z:
            names = z.namelist()
    else:
        with tarfile.open(sdist) as t:
            names = t.getnames()
    return any(n.endswith("/Cargo.toml") and n.count("/") <= 5 for n in names)


def run(cmd, cwd=None, env=None, timeout=600):
    t = time.monotonic()
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
        return ("ok" if p.returncode == 0 else "fail"), time.monotonic() - t, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return "timeout", time.monotonic() - t, "", ""


def scan_one(pkg: dict, work: Path, jail: str, python: str, frontend: str, timeout: int) -> dict:
    name = pkg["name"]
    res: dict = dict(pkg)
    try:
        meta = get_json(f"https://pypi.org/pypi/{name}/json")
    except Exception as e:  # noqa: BLE001 - recorded, not fatal
        res.update(result="metadata-failed", detail=str(e))
        return res
    version = meta["info"]["version"]
    files = meta.get("urls", [])
    sdists = [f for f in files if f["packagetype"] == "sdist"]
    wheels = [f for f in files if f["packagetype"] == "bdist_wheel"]
    res.update(
        version=version,
        has_wheel=bool(wheels),
        pure_wheel=any(f["filename"].endswith("-none-any.whl") for f in wheels),
    )
    if not sdists:
        res["result"] = "no-sdist"
        return res

    d = work / name
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    sdist = d / sdists[0]["filename"]
    download(sdists[0]["url"], sdist)
    bs = build_system(sdist)
    requires = bs.get("requires", DEFAULT_REQUIRES) if bs else DEFAULT_REQUIRES
    res["backend"] = bs.get("build-backend", "setuptools.build_meta:__legacy__")
    res["requires"] = requires

    venv = d / "venv"
    st, _, _, err = run(["uv", "venv", "--quiet", "--python", python, str(venv)])
    if st == "ok":
        st, _, _, err = run(
            ["uv", "pip", "install", "--quiet", "--python", str(venv / "bin/python"), *requires, "wheel"],
            timeout=timeout,
        )
    py = str(venv / "bin/python")
    if st == "ok":
        # Dynamic requirements (get_requires_for_build_wheel), asked of the
        # backend outside the jail, as pip and build do before building.
        with tempfile.TemporaryDirectory(dir=d) as tmp:
            env = dict(os.environ, TMPDIR=tmp)
            q = run([py, "-I", "-c", DYNAMIC_REQUIRES, str(sdist)], env=env, timeout=timeout)
        extra = []
        if q[0] == "ok":
            try:
                extra = json.loads(q[2].strip().splitlines()[-1])
            except (ValueError, IndexError):
                extra = []
        res["dynamic_requires"] = extra
        if extra:
            st, _, _, err = run(["uv", "pip", "install", "--quiet", "--python", py, *extra],
                                timeout=timeout)
    if st != "ok":
        res.update(result="build-deps-failed", detail=err[-1500:])
        return res

    with tempfile.TemporaryDirectory(dir=d) as tmp:
        out = d / "out-baseline"
        out.mkdir()
        env = dict(os.environ, TMPDIR=tmp)
        b = run([py, "-I", "-c", frontend, str(sdist), str(out)], env=env, timeout=timeout)
    res["baseline"] = {"status": b[0], "seconds": round(b[1], 1)}
    if b[0] != "ok":
        res.update(result="baseline-failed", detail=(b[3] or b[2])[-1500:])
        shutil.rmtree(venv, ignore_errors=True)
        return res

    audit = d / "audit.json"
    rust = has_cargo_manifest(sdist)
    res["rust"] = rust
    j = run([jail, "pep517", "wheel", "--python", py, "--out", str(d / "out-jail"),
             "--audit", str(audit), *(["--cargo-fetch"] if rust else []), str(sdist)],
            timeout=timeout)
    res["jailed"] = {"status": j[0], "seconds": round(j[1], 1)}
    try:
        log = json.loads(audit.read_text())
        res["refused"] = log["refused"]
        res["calls_seen"] = log["calls_seen"]
    except (OSError, ValueError):
        res["refused"] = []
    res["result"] = "ok" if j[0] == "ok" else "jail-failed"
    if j[0] != "ok":
        # Drop the audit summary buildjail prints after the build's own output.
        err = j[3].split("buildjail audit:")[0]
        res["detail"] = err[-2500:]
    shutil.rmtree(venv, ignore_errors=True)
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--top", type=int, default=300)
    ap.add_argument("--skip", type=int, default=0)
    ap.add_argument("--out", type=Path, default=Path("scan/results/pypi.jsonl"))
    ap.add_argument("--work", type=Path, default=Path("/tmp/buildjail-scan/pypi"))
    ap.add_argument("--buildjail", default=shutil.which("buildjail") or "buildjail")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--jobs", type=int, default=2)
    a = ap.parse_args()

    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.work.mkdir(parents=True, exist_ok=True)
    done = set()
    if a.out.exists():
        done = {json.loads(l)["name"] for l in a.out.read_text().splitlines() if l.strip()}
    frontend = subprocess.run([a.buildjail, "pep517", "frontend"], capture_output=True,
                              text=True, check=True).stdout
    rows = get_json(TOP_URL)["rows"][a.skip:a.top]
    todo = [{"name": r["project"], "downloads_30d": r["download_count"], "rank": i}
            for i, r in enumerate(rows, start=a.skip + 1) if r["project"] not in done]
    lock = threading.Lock()

    def job(p):
        try:
            r = scan_one(p, a.work, a.buildjail, a.python, frontend, a.timeout)
        except Exception as e:  # noqa: BLE001 - one bad package must not stop the scan
            r = dict(p, result="scan-error", detail=repr(e))
        with lock, a.out.open("a") as f:
            f.write(json.dumps(r) + "\n")
        print(f"{p['rank']:4} {p['name']:<32} {r['result']:<18} refused={len(r.get('refused', []))}",
              flush=True)
        shutil.rmtree(a.work / p["name"], ignore_errors=True)

    with cf.ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(job, todo))
    return 0


if __name__ == "__main__":
    sys.exit(main())
