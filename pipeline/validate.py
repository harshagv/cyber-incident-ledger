"""Validate incident files: JSON Schema plus the rules the schema cannot express.

    python -m pipeline.validate            # every file under data/incidents
    python -m pipeline.validate FILE ...   # specific files

Each entry is checked on its own (schema, dates, sources, severity, criteria). A full run also
checks the dataset as a whole for duplicates: two entries with the same title and date, the same
set of CVEs for the same kind of incident within 30 days, or the same victim and kind of incident
within 30 days. Related entries are fine (a worm and a later KEV listing of the CVE it used);
duplicates of one incident are not.

Exit status 1 if anything is invalid.
"""

from __future__ import annotations

import json
import re
import sys
from datetime import UTC, date, datetime
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from jsonschema import Draft202012Validator, FormatChecker

from collectors.base import safe_url

from . import criteria, moved, review, scoring, store
from .normalise import name_variants

SCHEMA_PATH = store.ROOT / "schema" / "incident.schema.json"
SEED_PATH = store.DATA / "seed" / "landmarks.yaml"
DISTINCT_PATH = store.DATA / "distinct_incidents.yaml"
TRACKERS_PATH = store.ROOT / "config" / "tracker_sites.yaml"
DUPLICATE_WINDOW_DAYS = 30


def reviewed_distinct(path: Path = DISTINCT_PATH) -> set[frozenset[str]]:
    """Pairs a maintainer has confirmed are separate incidents (data/distinct_incidents.yaml)."""
    if not path.exists():
        return set()
    data = yaml.safe_load(path.read_text()) or {}
    pairs = set()
    for item in data.get("distinct") or []:
        ids = item.get("ids") or []
        if len(ids) != 2 or not str(item.get("reason") or "").strip():
            raise ValueError(f"{path.name}: each entry needs two ids and a reason: {item!r}")
        pairs.add(frozenset(ids))
    return pairs


@lru_cache(maxsize=1)
def validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


@lru_cache(maxsize=1)
def seed_ids() -> frozenset[str] | None:
    if not SEED_PATH.exists():
        return None
    data = yaml.safe_load(SEED_PATH.read_text()) or {}
    return frozenset(e["id"] for e in data.get("incidents", []))


@lru_cache(maxsize=1)
def tracker_sites() -> frozenset[str]:
    """Hosts of third-party incident trackers, which are never a source."""
    data = yaml.safe_load(TRACKERS_PATH.read_text()) or {}
    return frozenset(t["host"].lower() for t in data["trackers"])


def is_tracker(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return any(host == t or host.endswith(f".{t}") for t in tracker_sites())


def validate_incident(inc: dict, path: Path | None = None, now: datetime | None = None) -> list[str]:
    errors = []
    for e in sorted(validator().iter_errors(inc), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in e.absolute_path) or "(root)"
        errors.append(f"schema: {where}: {e.message[:200]}")
    if errors:
        return errors  # the checks below assume a schema-valid document

    now = now or datetime.now(UTC)
    if inc["id"][:7] != inc["date_disclosed"][:7]:
        errors.append(f"id prefix {inc['id'][:7]} does not match date_disclosed {inc['date_disclosed']}")
    if inc["date_disclosed"] > now.date().isoformat():
        errors.append("date_disclosed is in the future")
    occurred = inc.get("date_occurred")
    if occurred and occurred > inc["date_disclosed"][: len(occurred)]:
        errors.append(f"date_occurred {occurred} is after date_disclosed {inc['date_disclosed']}")
    if inc["first_seen"] > inc["last_updated"]:
        errors.append("first_seen is after last_updated")
    if path is not None and path.resolve() != store.path_for(inc, path.parents[1]).resolve():
        errors.append(f"file should be at {inc['id'][:4]}/{inc['id']}.yaml")

    urls = [s["url"] for s in inc["sources"]]
    if len(urls) != len(set(urls)):
        errors.append("duplicate source URL")
    for url in urls + [a["attribution_source_url"] for a in inc["threat_actors"]]:
        if safe_url(url) is None:
            errors.append(f"unsafe or blocked URL: {url}")
        elif is_tracker(url):
            errors.append(f"tracker site used as a source: {url} (cite the official source it points to)")
    if not criteria.has_official_source(inc):
        errors.append("no official source: news and leak-site trackers cannot support an entry on their own")

    computed = scoring.severity(inc)
    if inc["severity"] != computed and not inc.get("severity_override_reason"):
        errors.append(
            f"severity is {inc['severity']} but scoring gives {computed} "
            f"(add severity_override_reason to keep it)"
        )

    errors += criteria.verify(inc)
    seeds = seed_ids()
    if "C8" in inc["criteria_met"] and seeds is not None and inc["id"] not in seeds:
        errors.append("C8 is reserved for entries in data/seed/landmarks.yaml")
    return errors


def _title_key(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", title.lower()).strip()


def duplicates(incidents: list[dict], distinct: set[frozenset[str]] = frozenset()) -> dict[str, list[str]]:
    """Pairs of entries that look like the same incident recorded twice, keyed by entry id."""
    found: dict[str, list[str]] = {}
    rows = []
    for inc in incidents:
        try:
            rows.append(
                (
                    inc,
                    date.fromisoformat(inc["date_disclosed"]),
                    _title_key(inc["title"]),
                    frozenset(inc.get("cves") or ()),
                    set(inc.get("incident_types") or ()),
                    {v for victim in inc.get("victims") or () for v in name_variants(victim["name"])},
                )
            )
        except (KeyError, TypeError, ValueError):
            continue  # the per-entry checks report malformed entries
    rows.sort(key=lambda r: r[1])
    for i, (a, da, ta, ca, ya, va) in enumerate(rows):
        for b, db, tb, cb, yb, vb in rows[i + 1 :]:
            gap = (db - da).days
            same_day_title = gap == 0 and ta == tb
            if gap > DUPLICATE_WINDOW_DAYS and not same_day_title:
                break  # rows are sorted by date, so nothing later is close enough
            reason = None
            if same_day_title:
                reason = "same title and date"
            elif ya & yb and ca and ca == cb:
                reason = f"same CVEs and incident type within {DUPLICATE_WINDOW_DAYS} days"
            elif ya & yb and va & vb:
                reason = f"same victim and incident type within {DUPLICATE_WINDOW_DAYS} days"
            if reason and frozenset((a["id"], b["id"])) not in distinct:
                found.setdefault(a["id"], []).append(f"possible duplicate of {b['id']} ({reason})")
                found.setdefault(b["id"], []).append(f"possible duplicate of {a['id']} ({reason})")
    return found


def validate_all(root: Path = store.INCIDENTS) -> dict[str, list[str]]:
    problems: dict[str, list[str]] = {}
    seen: dict[str, Path] = {}
    loaded: dict[str, tuple[dict, str]] = {}
    for path in sorted(root.glob("*/*.yaml")):
        try:
            inc = store.load_file(path)
        except Exception as exc:  # unreadable YAML
            problems[str(path)] = [f"cannot parse: {exc}"]
            continue
        errs = validate_incident(inc, path)
        if inc.get("id") in seen:
            errs.append(f"duplicate id, also in {seen[inc['id']]}")
        seen[inc.get("id")] = path
        key = str(path.relative_to(store.ROOT)) if path.is_relative_to(store.ROOT) else str(path)
        if isinstance(inc, dict) and isinstance(inc.get("id"), str):
            loaded[inc["id"]] = (inc, key)
        if errs:
            problems[key] = errs
    old_ids = moved.load(root.parent / moved.MOVED)
    distinct = {frozenset(old_ids.get(i, i) for i in pair) for pair in reviewed_distinct()}
    for eid, errs in duplicates([inc for inc, _ in loaded.values()], distinct).items():
        problems.setdefault(loaded[eid][1], []).extend(errs)
    return problems


def main(argv: list[str]) -> int:
    if argv:
        problems = {}
        for p in map(Path, argv):
            errs = validate_incident(store.load_file(p), p)
            if errs:
                problems[str(p)] = errs
        count = len(argv)
    else:
        problems = validate_all()
        entries = store.load_all()
        old_ids = moved.load(store.DATA / moved.MOVED)
        errs = moved.problems(old_ids, entries)
        if errs:
            problems[f"data/{moved.MOVED}"] = errs
        errs = review.decision_problems(store.DATA / review.DECISIONS, entries, old_ids)
        if errs:
            problems[f"data/{review.DECISIONS}"] = errs
        count = len(list(store.INCIDENTS.glob("*/*.yaml")))
    for path, errs in problems.items():
        for e in errs:
            print(f"{path}: {e}")
    print(f"validated {count} file(s): {len(problems)} with errors")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
