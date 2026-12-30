"""Say which sources keep failing, so a blind spot does not go unnoticed.

    python -m pipeline.health_alert --body alert.md

Reads data/source_health.json. A source that has failed or been skipped in FAILING_RUNS runs in a
row is reported, official sources first. News feeds count too: an incident that only a news feed
would have pointed to is missed without any other sign.
Writes the issue text to --body and, inside GitHub Actions, failing=<count> to $GITHUB_OUTPUT.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

# standard library only: the workflow runs this without installing dependencies
DATA = Path(__file__).resolve().parents[1] / "data"
FAILING_RUNS = 3  # three days at one run a day


def failing(health: dict) -> list[dict]:
    rows = [
        r
        for r in health.get("sources", [])
        if r["status"] in {"failed", "skipped"} and r.get("consecutive_failures", 0) >= FAILING_RUNS
    ]
    return sorted(rows, key=lambda r: (r["tier"] > 2, -r["consecutive_failures"], r["source"]))


def _code(text) -> str:
    """Untrusted text as inline code: no markup, links, mentions or table breaks."""
    return "`" + (re.sub(r"[`|\s]+", " ", str(text or "no reason recorded")).strip()[:200] or "-") + "`"


def body(rows: list[dict]) -> str:
    lines = [
        "These sources have failed in several runs in a row. Incidents that only they report are",
        "missing from the ledger, or from its review list (tier 3, news), until they work again.",
        "",
        "| Source | Tier | Failed runs in a row | Last worked | Reason |",
        "|---|---|---:|---|---|",
    ]
    for r in rows:
        last = r.get("last_ok") or "no successful run on record"
        lines.append(
            f"| {_code(r['source'])} | {int(r['tier'])} | {int(r['consecutive_failures'])} "
            f"| {last} | {_code(r.get('error'))} |"
        )
    lines += [
        "",
        "Check whether the address, format or terms have changed. If the source refuses automated",
        "requests, do not work around it: disable it in `config/sources.yaml` with the reason, and",
        "check it by hand. This issue is updated after each run and closes when they all recover.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=DATA)
    ap.add_argument("--body", type=Path, required=True)
    args = ap.parse_args(argv)
    rows = failing(json.loads((args.data / "source_health.json").read_text(encoding="utf-8")))
    args.body.write_text(body(rows), encoding="utf-8")
    names = ", ".join(r["source"] for r in rows) or "none"
    print(f"sources failing {FAILING_RUNS}+ runs in a row: {names}")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"failing={len(rows)}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
