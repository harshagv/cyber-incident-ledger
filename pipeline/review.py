"""The review list: leads from the news for an editor to check against an official source.

    python -m pipeline.review                                      # show what needs checking
    python -m pipeline.review decide amp-bank rejected --reason "..."
    python -m pipeline.review decide coles waiting --reason "..."
    python -m pipeline.review decide coles added --entry <entry id> --reason "..."

News finds incidents; it never proves them, supplies their facts or creates an entry, however
many outlets carry the story. A report about an incident that may meet a criterion goes to
data/review_list.json. An editor looks for the filing, the organisation's own notice or the
government statement, and adds an entry from that. One report is enough to be listed, because
being listed asserts nothing.

Outlets that repeat one statement, or one attacker's claim, count as one origin. The count only
sets the order of the list.

Decisions are kept in data/review_decisions.yaml:

* added     an entry now covers it, citing an official source;
* rejected  it does not qualify. It comes back if a later report suggests a criterion that was
            not considered, or is dated more than FOLLOW_UP_DAYS after the check;
* waiting   checked, no official source yet. It stays listed, below the unchecked leads.

An organisation also leaves the list when an entry for it exists, or LISTED_DAYS after its
last report.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import yaml

from collectors.base import Candidate, safe_url
from collectors.signals import NOT_STATED, STATEMENT

from . import criteria, store
from .dedupe import FOLLOW_UP_DAYS, VICTIM_THRESHOLD, victim_similarity
from .normalise import iso, norm_name

REVIEW_LIST = "review_list.json"
DECISIONS = "review_decisions.yaml"
OUTCOMES = ("added", "rejected", "waiting")
LISTED_DAYS = 60
MAX_ITEMS = 200
MAX_REPORTS = 5
LARGE = 1_000_000
UNNAMED = "Organisation not recognised (see the report)"
DISCLAIMER = (
    "Unverified leads for editors, not findings. Being listed does not mean that an organisation "
    "had an incident, was at fault or disclosed anything. Each item is a link to a news report and "
    "facts derived from it automatically, which may be wrong. Nothing here is part of the ledger "
    "until an official source confirms it."
)
_GOVERNMENT = re.compile(
    r"\b(Department|Ministry|Affairs|Treasury|Parliament|Government|Commission|Agency)\b"
)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:80]


def _by_number(checks) -> list[str]:
    return sorted(set(checks), key=lambda c: int(c[1:]))


def reasons(c: Candidate, name: str | None) -> tuple[list[str], list[str]]:
    """Why an editor should look, and which criteria an official source could support."""
    s, types = c.signals, set(c.incident_types)
    found: list[tuple[str, str]] = []
    if (c.records_affected or 0) >= LARGE:
        found.append(("C1", "a report puts the number affected at one million or more"))
    if name:
        if "supply-chain" in types:
            found.append(("C4", "the report describes a supply-chain compromise"))
        if types & {"ransomware", "wiper"} and s.get("outage"):
            found.append(("C5", "the report describes a destructive attack that disrupted services"))
        if s.get("disclosed"):
            found.append(("C7", "the report mentions a regulator or a market announcement"))
        if _GOVERNMENT.search(name):
            found.append(("C10", "the organisation looks like a government body"))
        elif s.get("region"):
            found.append(("C7", f"no official source for {s['region']} can be read automatically"))
    return [why for _, why in found], _by_number(check for check, _ in found)


def separate_origins(reports: list[dict]) -> int:
    """How many different origins the reports have, at most.

    Reports of one statement or one attacker's claim share an origin, and a report that credits
    another outlet shares that outlet's. A report that does not say counts as its own outlet's
    work, so the true number can be lower.
    """
    return len({r["outlet"] if r.get("origin", NOT_STATED) == NOT_STATED else r["origin"] for r in reports})


def _figures_differ(reports: list[dict]) -> bool:
    n = [r["records_claimed"] for r in reports if r.get("records_claimed")]
    return bool(n) and max(n) > 1.1 * min(n)


def _covered(name: str, day: date, entries: dict[str, dict]) -> bool:
    """True when the ledger already has an entry this report could be about."""
    probe = {"victims": [{"name": name}]}
    for inc in entries.values():
        gap = abs((day - date.fromisoformat(inc["date_disclosed"])).days)
        if gap <= FOLLOW_UP_DAYS and victim_similarity(inc, probe) >= VICTIM_THRESHOLD:
            return True
    return False


# --------------------------------------------------------------------------- decisions


def load_decisions(path: Path) -> dict[str, dict]:
    """The latest decision for each lead. Raises ValueError if the file is malformed."""
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out: dict[str, dict] = {}
    for row in data.get("decisions") or []:
        where = f"{path.name}: {row.get('id') if isinstance(row, dict) else row!r}"
        if not isinstance(row, dict) or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(row.get("id") or "")):
            raise ValueError(f"{where}: needs the id of a review list item")
        if row.get("decision") not in OUTCOMES:
            raise ValueError(f"{where}: decision must be one of {', '.join(OUTCOMES)}")
        if not str(row.get("reason") or "").strip():
            raise ValueError(f"{where}: needs a reason")
        try:
            checked = date.fromisoformat(str(row.get("checked_on")))
        except ValueError:
            raise ValueError(f"{where}: checked_on must be a date (YYYY-MM-DD)") from None
        if row["decision"] == "added" and not (row.get("entry") and row.get("official_url")):
            raise ValueError(f"{where}: an added lead needs its entry and official_url")
        if row.get("official_url") and safe_url(row["official_url"]) is None:
            raise ValueError(f"{where}: official_url is unsafe or blocked")
        row = {**row, "checked_on": checked, "considered": list(row.get("considered") or [])}
        if row["id"] not in out or checked >= out[row["id"]]["checked_on"]:
            out[row["id"]] = row
    return out


def decision_problems(path: Path, entries: dict[str, dict]) -> list[str]:
    """What is wrong with the decisions file, for python -m pipeline.validate."""
    try:
        decisions = load_decisions(path)
    except (ValueError, yaml.YAMLError) as exc:
        return [str(exc)]
    problems = []
    for d in decisions.values():
        if d["checked_on"] > datetime.now(UTC).date() + timedelta(days=1):  # ahead of UTC in Sydney
            problems.append(f"{d['id']}: checked_on is in the future")
        if d["decision"] != "added":
            continue
        inc = entries.get(d["entry"])
        if inc is None:
            problems.append(f"{d['id']}: there is no entry {d['entry']}")
        elif d["official_url"] not in {
            s["url"] for s in inc["sources"] if s["kind"] not in criteria.UNOFFICIAL_KINDS
        }:
            problems.append(f"{d['id']}: official_url is not an official source of {d['entry']}")
    return problems


def _settled(d: dict | None, day: str, check: list[str]) -> bool:
    """True when an editor has already ruled on what this report says."""
    if d is None or d["decision"] == "waiting":
        return False
    if date.fromisoformat(day) > d["checked_on"] + timedelta(days=FOLLOW_UP_DAYS):
        return False
    return not d["considered"] or set(check) <= set(d["considered"])


# --------------------------------------------------------------------------- the list


def _add(items: dict[str, dict], c: Candidate, name: str | None) -> None:
    why, check = reasons(c, name)
    if not why:
        return
    day = c.date_disclosed.isoformat()
    if name:
        key = _slug(norm_name(name)) or _slug(name)
    else:
        key = "report-" + hashlib.sha256(c.url.encode()).hexdigest()[:8]
    if not key:
        return
    item = items.setdefault(
        key,
        {
            "id": key,
            "organisation": name or UNNAMED,
            "first_reported": day,
            "last_reported": day,
            "check": [],
            "reasons": [],
            "reports": [],
        },
    )
    item["first_reported"] = min(item["first_reported"], day)
    item["last_reported"] = max(item["last_reported"], day)
    item["check"] = _by_number([*item["check"], *check])
    item["reasons"] += [w for w in why if w not in item["reasons"]]
    if c.url not in {r["url"] for r in item["reports"]} and len(item["reports"]) < MAX_REPORTS:
        item["reports"].append(
            {
                "outlet": c.signals.get("outlet"),
                "date": day,
                "url": c.url,
                "origin": c.signals.get("origin") or NOT_STATED,
                "records_claimed": c.signals.get("records_claimed"),
            }
        )


def _carry(previous: dict | None) -> dict[str, dict]:
    items = {}
    for row in (previous or {}).get("items", []):
        try:
            date.fromisoformat(row["first_reported"]), date.fromisoformat(row["last_reported"])
            items[row["id"]] = {
                "id": row["id"],
                "organisation": row["organisation"],
                "first_reported": row["first_reported"],
                "last_reported": row["last_reported"],
                "check": _by_number(row["check"]),
                "reasons": list(row["reasons"]),
                "reports": [
                    {"origin": NOT_STATED, "records_claimed": None, **r} for r in row["reports"] if r["url"]
                ],
            }
        except (KeyError, TypeError, ValueError, AttributeError):
            continue  # a malformed hand edit loses that row, not the run
    return items


def update(
    previous: dict | None,
    reports: list[Candidate],
    entries: dict[str, dict],
    now: datetime,
    decisions: dict[str, dict] | None = None,
) -> dict:
    """The new review list: what was listed, plus these reports, minus what is settled."""
    decisions = decisions or {}
    items = _carry(previous)
    for c in reports:
        s = c.signals
        about_incident = s.get("incident") or (c.records_affected or 0) >= LARGE
        if c.kind != "news" or c.role != "discovery" or not about_incident:
            continue
        for name in [v["name"] for v in c.victims] or [None]:
            _add(items, c, name)

    oldest = (now - timedelta(days=LISTED_DAYS)).date().isoformat()
    known = {s["url"] for inc in entries.values() for s in inc.get("sources", [])}
    kept = []
    for i in items.values():
        d = decisions.get(i["id"])
        if i["last_reported"] < oldest or _settled(d, i["last_reported"], i["check"]):
            continue
        if any(r["url"] in known for r in i["reports"]) and i["organisation"] == UNNAMED:
            continue
        if _covered(i["organisation"], date.fromisoformat(i["last_reported"]), entries):
            continue
        i["separate_origins"] = separate_origins(i["reports"])
        i["figures_differ"] = _figures_differ(i["reports"])
        if d:  # waiting, or back on the list after a rejection
            i["last_check"] = {
                "decision": d["decision"],
                "checked_on": d["checked_on"].isoformat(),
                "reason": d["reason"],
            }
        kept.append(i)
    # unchecked first, then those whose organisation has spoken, then by separate origins and date
    kept.sort(key=lambda i: i["organisation"].lower())
    kept.sort(
        key=lambda i: (
            i.get("last_check", {}).get("decision") != "waiting",
            any(r["origin"] == STATEMENT for r in i["reports"]),
            i["separate_origins"],
            i["last_reported"],
        ),
        reverse=True,
    )
    return {
        "disclaimer": DISCLAIMER,
        "generated_at": iso(now),
        "kept_days": LISTED_DAYS,
        "items": kept[:MAX_ITEMS],
    }


# --------------------------------------------------------------------------- command line


def _show(listed: dict) -> None:
    for i in listed["items"]:
        print(f"{i['id']}  {i['organisation']}: check {', '.join(i['check'])}")
        print(f"    {'; '.join(i['reasons'])}")
        print(f"    at most {i['separate_origins']} separate origin(s), last reported {i['last_reported']}")
        if i["figures_differ"]:
            print("    outlets give different figures: take the number from the official source")
        if "last_check" in i:
            c = i["last_check"]
            print(f"    {c['decision']} on {c['checked_on']}: {c['reason']}")
        for r in i["reports"]:
            print(f"    {r['date']} {r['outlet']} ({r['origin']}): {r['url']}")
    print(f"{len(listed['items'])} lead(s). {DISCLAIMER}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=store.DATA)
    sub = ap.add_subparsers(dest="command")
    dec = sub.add_parser("decide", help="record what an editor found")
    dec.add_argument("id")
    dec.add_argument("decision", choices=OUTCOMES)
    dec.add_argument("--reason", required=True, help="what was checked and found")
    dec.add_argument("--entry", help="id of the entry that covers it (added)")
    dec.add_argument("--official-url", help="official source; taken from the entry when it has one only")
    args = ap.parse_args(argv)

    list_path, dec_path = args.data / REVIEW_LIST, args.data / DECISIONS
    listed = store.read_json(list_path) if list_path.exists() else {"items": []}
    if args.command != "decide":
        _show(listed)
        return 0

    item = next((i for i in listed["items"] if i["id"] == args.id), None)
    if item is None:
        print(f"{args.id} is not on the review list", file=sys.stderr)
        return 1
    entries = store.load_all(args.data / "incidents")
    url = args.official_url
    if args.decision == "added" and not url and args.entry in entries:
        official = [
            s["url"] for s in entries[args.entry]["sources"] if s["kind"] not in criteria.UNOFFICIAL_KINDS
        ]
        url = official[0] if len(official) == 1 else None
    now = datetime.now(UTC).replace(microsecond=0)
    row = {
        "id": args.id,
        "organisation": item["organisation"],
        "decision": args.decision,
        "checked_on": now.date(),
        "considered": item["check"],
        "reason": args.reason,
        "official_url": url,
        "entry": args.entry,
    }
    row = {k: v for k, v in row.items() if v is not None}
    before = dec_path.read_text(encoding="utf-8") if dec_path.exists() else "decisions:\n"
    # append below the existing rows, so the comments and history in the file survive
    text = re.sub(r"^decisions:\s*\[\]\s*$", "decisions:", before, flags=re.M).rstrip("\n") + "\n"
    text += yaml.safe_dump([row], sort_keys=False, allow_unicode=True, width=100)
    dec_path.write_text(text, encoding="utf-8")
    problems = decision_problems(dec_path, entries)
    if problems:
        dec_path.write_text(before, encoding="utf-8")
        print("not recorded: " + "; ".join(problems), file=sys.stderr)
        return 1
    store.write_json(list_path, update(listed, [], entries, now, load_decisions(dec_path)))
    print(f"recorded: {args.id} {args.decision}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
