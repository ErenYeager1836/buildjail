#!/usr/bin/env python3
"""Summarize scan/results/*.jsonl as Markdown tables (used for SCAN.md).

    python3 scan/report.py scan/results/crates.jsonl scan/results/pypi.jsonl
"""

from __future__ import annotations

import collections
import json
import sys


def load(path: str) -> list[dict]:
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def outcome_table(rows: list[dict], unit: str) -> str:
    c = collections.Counter(r["result"] for r in rows)
    built = c["ok"] + c["jail-failed"]
    lines = [
        f"| {unit} | count |",
        "|---|---:|",
        f"| scanned | {len(rows)} |",
    ]
    for k in ["no-sdist", "metadata-failed", "fetch-failed", "build-deps-failed",
              "baseline-failed", "scan-error"]:
        if c[k]:
            lines.append(f"| excluded: {k} | {c[k]} |")
    lines.append(f"| **build without the jail** | **{built}** |")
    lines.append(f"| ... and also in the jail, default policy | {c['ok']} ({pct(c['ok'], built)}) |")
    lines.append(f"| ... and fail only in the jail | {c['jail-failed']} |")
    return "\n".join(lines)


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.1f}%" if b else "n/a"


def refusals(rows: list[dict], skip_by: tuple[str, ...] = ()) -> str:
    agg: dict = collections.defaultdict(set)
    for r in rows:
        for x in r.get("refused", []):
            if x["by"] in skip_by:
                continue
            agg[(x["op"], x["target"], x["by"])].add(r["name"])
    if not agg:
        return "_none_"
    lines = ["| op | target | by | in builds of |", "|---|---|---|---|"]
    for (op, target, by), names in sorted(agg.items(), key=lambda kv: -len(kv[1])):
        shown = ", ".join(sorted(names)[:4]) + (" ..." if len(names) > 4 else "")
        lines.append(f"| {op} | `{target}` | {by} | {shown} |")
    return "\n".join(lines)


def failures(rows: list[dict]) -> str:
    bad = [r for r in rows if r["result"] == "jail-failed"]
    if not bad:
        return "_none_"
    lines = ["| package | refused |", "|---|---|"]
    for r in bad:
        ref = "; ".join(f"{x['op']} `{x['target']}` ({x['by']})" for x in r.get("refused", [])[:4])
        lines.append(f"| {r['name']} {r.get('version', '')} | {ref or 'nothing recorded'} |")
    return "\n".join(lines)


def main() -> int:
    for path in sys.argv[1:]:
        rows = load(path)
        print(f"## {path}\n")
        print(outcome_table(rows, "packages"))
        print("\n### Fail only in the jail\n")
        print(failures(rows))
        print("\n### Refused accesses (builds that passed included)\n")
        print(refusals(rows))
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
