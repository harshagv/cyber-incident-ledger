"""The rejection log: reports that went no further, and why.

    python -m pipeline.rejections                       # what was turned away, newest first
    python -m pipeline.rejections --reason organisation # only reasons containing a word

A missed incident is either one no source carried or one the pipeline saw and turned away.
data/rejected_leads.json tells the two apart. Each row is a link, a date, the stage and the
reason. Items that were never about an incident are only counted (data/run_history.json).

Stages: extraction (a collector could not use the report), criteria (an official record met no
inclusion criterion), review (an editor turned it down, or the list was full).

Headlines are kept only where the outlet's terms allow it and only if they seem to name no person.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from collectors.base import clean_text, safe_url
from collectors.signals import may_name_a_person

from . import store
from .normalise import iso

REJECTED = "rejected_leads.json"
KEPT_DAYS = 14
MAX_ROWS = 1000
NOTE = (
    "Reports the pipeline turned away, with the reason, so that a missed incident can be traced. "
    "Unverified, chosen automatically and often not incidents at all. Not findings about anyone."
)


def _row(raw: dict) -> dict | None:
    url = safe_url(raw.get("url"))
    if not url or not raw.get("reason"):
        return None
    headline = clean_text(raw.get("headline"), 200) if raw.get("may_store_headline", True) else ""
    row = {
        "source": raw["source"],
        "outlet": raw.get("outlet"),
        "date": raw.get("date"),
        "stage": raw.get("stage", "extraction"),
        "reason": raw["reason"],
        "organisation": raw.get("organisation"),
        "headline": headline if headline and not may_name_a_person(headline) else None,
        "url": url,
    }
    return {k: v for k, v in row.items() if v is not None}


def update(previous: dict | None, rejected: list[dict], now: datetime, listed_urls: set[str]) -> dict:
    """Earlier rows still in date plus these, minus reports that have since been listed or used."""
    oldest = (now - timedelta(days=KEPT_DAYS)).date().isoformat()
    rows: dict[str, dict] = {}
    for raw in [*(previous or {}).get("items", []), *rejected]:
        try:
            row = _row(raw)
        except (KeyError, TypeError, AttributeError):
            continue  # a malformed hand edit loses that row, not the run
        if row and (row.get("date") or iso(now)[:10]) >= oldest and row["url"] not in listed_urls:
            rows[row["url"]] = row
    kept = sorted(rows.values(), key=lambda r: (r.get("date") or "", r["url"]), reverse=True)
    return {
        "note": NOTE,
        "generated_at": iso(now),
        "kept_days": KEPT_DAYS,
        "reasons": dict(Counter(r["reason"] for r in kept).most_common()),
        "not_shown": max(0, len(kept) - MAX_ROWS),
        "items": kept[:MAX_ROWS],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=store.DATA)
    ap.add_argument("--reason", default="", help="only reasons containing this text")
    args = ap.parse_args(argv)
    path = args.data / REJECTED
    log = store.read_json(path) if path.exists() else {"items": [], "reasons": {}}
    for r in log["items"]:
        if args.reason.lower() in r["reason"].lower():
            what = r.get("organisation") or r.get("headline") or r["url"]
            print(f"{r.get('date', 'no date')}  {r['source']}: {what}\n    {r['stage']}: {r['reason']}")
    for reason, n in log["reasons"].items():
        print(f"{n:5}  {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
