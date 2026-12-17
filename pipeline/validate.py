"""Validate incident files: JSON Schema plus the rules the schema cannot express.

    python -m pipeline.validate            # every file under data/incidents
    python -m pipeline.validate FILE ...   # specific files

Exit status 1 if anything is invalid.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from collectors.base import safe_url

from . import criteria, scoring, store

SCHEMA_PATH = store.ROOT / "schema" / "incident.schema.json"
SEED_PATH = store.DATA / "seed" / "landmarks.yaml"


@lru_cache(maxsize=1)
def validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


@lru_cache(maxsize=1)
def seed_ids() -> frozenset[str] | None:
    if not SEED_PATH.exists():
        return None
    import yaml

    data = yaml.safe_load(SEED_PATH.read_text()) or {}
    return frozenset(e["id"] for e in data.get("incidents", []))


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


def validate_all(root: Path = store.INCIDENTS) -> dict[str, list[str]]:
    problems: dict[str, list[str]] = {}
    seen: dict[str, Path] = {}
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
        if errs:
            problems[str(path.relative_to(store.ROOT)) if path.is_relative_to(store.ROOT) else str(path)] = (
                errs
            )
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
        count = len(list(store.INCIDENTS.glob("*/*.yaml")))
    for path, errs in problems.items():
        for e in errs:
            print(f"{path}: {e}")
    print(f"validated {count} file(s): {len(problems)} with errors")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
