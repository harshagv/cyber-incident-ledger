"""Import the hand-curated landmark seed (criterion C8) from data/seed/landmarks.yaml.

The seed is authoritative for the fields it sets. Sources that collectors attached to a
landmark entry are kept. EPSS scores come from the run's EPSS enrichment; the stable CVE
facts (CVSS, KEV status) are curated in the seed.
"""

from __future__ import annotations

import copy
from datetime import datetime
from pathlib import Path

import yaml

from . import criteria, scoring, store
from .normalise import clamp, iso, ordered

SEED_PATH = store.DATA / "seed" / "landmarks.yaml"
CURATED = (
    "title",
    "date_disclosed",
    "date_occurred",
    "date_precision",
    "victims",
    "affected_products",
    "incident_types",
    "threat_actors",
    "cves",
    "records_affected",
    "funds_stolen_usd",
    "impact_summary",
    "severity_override_reason",
)
EPSS_KEYS = ("epss", "epss_percentile")


def load(path: Path = SEED_PATH) -> tuple[str, list[dict]]:
    data = store._plain(yaml.safe_load(path.read_text()) or {})
    return data["checked_at"], data.get("incidents", [])


def seed_cves(path: Path = SEED_PATH) -> list[str]:
    if not path.exists():
        return []
    _, entries = load(path)
    return sorted({c for e in entries for c in e.get("cves", [])})


def build(entry: dict, checked_at: str, existing: dict | None, now: datetime, epss: dict | None) -> dict:
    """The full incident for one seed entry, merged over the stored version if any."""
    inc: dict = {"id": entry["id"]}
    for key in CURATED:
        if key in entry:
            inc[key] = copy.deepcopy(entry[key])
    inc.setdefault("affected_products", [])

    old_metrics = {m["id"]: m for m in (existing or {}).get("cve_metrics", [])}
    metrics = []
    for m in entry.get("cve_metrics", []) or [{"id": c} for c in entry.get("cves", [])]:
        m = dict(m)
        for k in EPSS_KEYS:
            fresh = (epss or {}).get(m["id"], {}).get(k)
            m[k] = fresh if fresh is not None else old_metrics.get(m["id"], {}).get(k)
        metrics.append({k: v for k, v in m.items() if v is not None or k in EPSS_KEYS})
    if metrics:
        inc["cve_metrics"] = metrics

    # a source added after the file's last full check carries its own checked_at
    sources = [
        {**{k: v for k, v in s.items() if k != "checked_at"}, "retrieved_at": s.get("checked_at", checked_at)}
        for s in entry["sources"]
    ]
    seen = {s["url"] for s in sources}
    for s in (existing or {}).get("sources", []):
        if s["url"] not in seen:
            sources.append(s)
            seen.add(s["url"])
    inc["sources"] = sources
    inc["status"] = "confirmed"
    claimed = {"C8", *entry.get("criteria", [])}
    kept = set((existing or {}).get("criteria_met", []))  # includes criteria collectors derived
    inc["criteria_met"] = sorted(
        claimed | kept | criteria.derive({**inc, "criteria_met": sorted(claimed)}, {})
    )
    if not inc.get("severity_override_reason"):
        inc["severity"] = scoring.severity(inc)
    inc["first_seen"] = (existing or {}).get("first_seen", iso(now))
    inc["last_updated"] = (existing or {}).get("last_updated", iso(now))
    clamp(inc)
    out = ordered(inc)
    if existing is not None and _differs(out, existing):
        out["last_updated"] = iso(now)
    return out


def _differs(a: dict, b: dict) -> bool:
    strip = {"last_updated"}
    return {k: v for k, v in a.items() if k not in strip} != {k: v for k, v in b.items() if k not in strip}


def apply(
    entries: dict[str, dict], now: datetime, epss: dict | None = None, path: Path = SEED_PATH, merge_log=None
) -> tuple[list[str], list[str]]:
    """Create or refresh landmark entries in place. Returns (created ids, updated ids)."""
    if not path.exists():
        return [], []
    checked_at, seed_entries = load(path)
    created, updated = [], []
    for entry in seed_entries:
        old = entries.get(entry["id"])
        inc = build(entry, checked_at, old, now, epss)
        if old is None:
            created.append(inc["id"])
            if merge_log:
                merge_log.write("create", inc["id"], origin="seed", criteria=inc["criteria_met"])
        elif _differs(inc, old):
            updated.append(inc["id"])
            if merge_log:
                merge_log.write("seed-refresh", inc["id"], origin="seed")
        else:
            continue
        entries[inc["id"]] = inc
    return created, updated


def main(argv: list[str] | None = None) -> int:
    """Import seed edits into data/ without running the collectors."""
    import argparse
    import sys
    from datetime import UTC

    from . import validate
    from .dedupe import MergeLog

    ap = argparse.ArgumentParser(description=main.__doc__)
    ap.add_argument("--data", type=Path, default=store.DATA)
    args = ap.parse_args(argv)
    now = datetime.now(UTC).replace(microsecond=0)
    incidents_dir = args.data / "incidents"
    entries = store.load_all(incidents_dir)
    log = MergeLog(args.data / "merge_log.jsonl", now)
    created, updated = apply(entries, now, merge_log=log)
    errors = {eid: validate.validate_incident(entries[eid], now=now) for eid in created + updated}
    errors = {k: v for k, v in errors.items() if v}
    if errors:
        for eid, errs in errors.items():
            print(f"{eid}: {errs}", file=sys.stderr)
        return 3
    for eid in created + updated:
        store.write(entries[eid], incidents_dir)
    log.flush()
    print(f"seed: +{len(created)} new, {len(updated)} updated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
