"""Regenerate INCIDENTS.md (or ledger/YYYY.md), data/incidents.json and feed.xml.

    python -m pipeline.render [--sort asc|desc]
    python -m pipeline.render --check    # exit 1 if any generated file is out of date; write nothing

Output depends only on the dataset, data/run_report.json and data/.last_run, so rendering
twice gives identical files and an unchanged dataset produces no commit.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

import yaml

from . import render_feed, render_md, store

CONFIG = store.ROOT / store.LEDGER_CONFIG


def load_config(path: Path = CONFIG) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def last_run_time(data: Path) -> datetime:
    marker = data / ".last_run"
    if marker.exists():
        return datetime.strptime(marker.read_text().strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    return datetime(1970, 1, 1, tzinfo=UTC)


def latest_ids(data: Path) -> list[str]:
    report = data / "run_report.json"
    if not report.exists():
        return []
    rep = json.loads(report.read_text(encoding="utf-8"))
    renamed = rep.get("renamed", {})
    return [renamed.get(i, i) for i in rep.get("created", [])]


def incidents_json(incidents: dict[str, dict], last_run: datetime, cfg: dict) -> dict:
    items = sorted(incidents.values(), key=lambda i: (i["date_disclosed"], i["id"]))
    return {
        "title": "Cyber Incident Ledger",
        "generated_at": last_run.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(items),
        "license": "CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)",
        "license_note": "Linked sources keep their own rights.",
        "schema": f"{cfg['repo_url']}/blob/main/schema/incident.schema.json",
        "incidents": items,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=store.ROOT)
    ap.add_argument("--sort", choices=["asc", "desc"], help="override config/ledger.yaml incidents_md.sort")
    ap.add_argument("--check", action="store_true", help="report out-of-date generated files; write nothing")
    args = ap.parse_args(argv)
    cfg = load_config(args.root / store.LEDGER_CONFIG)
    data = args.root / "data"
    incidents = store.load_all(data / "incidents")
    last_run = last_run_time(data)
    md_cfg = cfg["incidents_md"]

    files = render_md.render(
        incidents,
        latest_ids(data),
        last_run,
        order=args.sort or md_cfg["sort"],
        split_bytes=int(md_cfg["split_bytes"]),
        latest_limit=int(md_cfg["latest_limit"]),
    )
    payload = json.dumps(incidents_json(incidents, last_run, cfg), indent=1, ensure_ascii=False) + "\n"
    feed = render_feed.render(incidents, last_run, cfg["site_url"], int(cfg["feed"]["limit"]))

    if args.check:
        expected = {args.root / rel: content for rel, content in files.items()}
        expected[data / "incidents.json"] = payload
        expected[args.root / "feed.xml"] = feed
        stale = [p for p, c in expected.items() if not p.exists() or p.read_text(encoding="utf-8") != c]
        ledger_dir = args.root / "ledger"
        if ledger_dir.exists():
            stale += [p for p in ledger_dir.glob("*.md") if p not in expected]
        for path in stale:
            print(f"out of date: {path.relative_to(args.root)}")
        print(
            f"checked {len(expected)} generated file(s), {len(incidents)} incidents: {len(stale)} out of date"
        )
        if stale:
            print("run: python -m pipeline.render")
        return 1 if stale else 0

    changed = render_md.write(args.root, files)
    for path, content in ((data / "incidents.json", payload), (args.root / "feed.xml", feed)):
        if not path.exists() or path.read_text(encoding="utf-8") != content:
            path.write_text(content, encoding="utf-8")
            changed.append(path)
    print(f"rendered {len(incidents)} incidents; {len(changed)} file(s) changed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
