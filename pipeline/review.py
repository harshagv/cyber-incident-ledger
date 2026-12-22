"""The review list: news reports that probably have an official disclosure behind them.

News never proves that an incident was disclosed to a regulator (C7) or that a national
government body was compromised (C10), so the pipeline does not claim those criteria from
news. It would be wrong to drop such a report silently, though: some countries publish
nothing we may read automatically (the ASX terms of use forbid robots, and the OAIC does not
name the organisations that notify it). Those reports go to data/review_list.json, where an
editor looks for the filing or the organisation's own notice and adds an entry from that.

One report is enough to get on the list, because being listed asserts nothing. An
organisation leaves it when an entry for it exists, or LISTED_DAYS after its last report.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta

from collectors.base import Candidate

from .dedupe import FOLLOW_UP_DAYS, VICTIM_THRESHOLD, victim_similarity
from .normalise import iso, norm_name

REVIEW_LIST = "review_list.json"
LISTED_DAYS = 60
MAX_ITEMS = 200
MAX_REPORTS = 5
DISCLAIMER = (
    "Unverified leads for editors, not findings. Being listed does not mean that an organisation "
    "had an incident, was at fault or disclosed anything. Each item is a link to a news report and "
    "facts derived from it automatically, which may be wrong. Nothing here is part of the ledger "
    "until an official source confirms it."
)
_GOVERNMENT = re.compile(
    r"\b(Department|Ministry|Affairs|Treasury|Parliament|Government|Commission|Agency)\b"
)


def reasons(c: Candidate, name: str) -> tuple[list[str], list[str]]:
    """Why an editor should look, and which criteria an official source could support."""
    why, check = [], []
    if c.signals.get("disclosed"):
        why.append("the report mentions a regulator or a market announcement")
        check.append("C7")
    if _GOVERNMENT.search(name):
        why.append("the organisation looks like a government body")
        check.append("C10")
    if c.signals.get("region"):
        why.append(f"no official source for {c.signals['region']} can be read automatically")
        if "C10" not in check:
            check.append("C7")
    return why, sorted(set(check))


def _covered(name: str, day: date, entries: dict[str, dict]) -> bool:
    """True when the ledger already has an entry this report could be about."""
    probe = {"victims": [{"name": name}]}
    for inc in entries.values():
        gap = abs((day - date.fromisoformat(inc["date_disclosed"])).days)
        if gap <= FOLLOW_UP_DAYS and victim_similarity(inc, probe) >= VICTIM_THRESHOLD:
            return True
    return False


def update(previous: dict | None, fresh: list[Candidate], entries: dict[str, dict], now: datetime) -> dict:
    """The new review list: what was listed, plus this run's reports, minus what is settled."""
    items: dict[str, dict] = {}
    for row in (previous or {}).get("items", []):
        try:
            date.fromisoformat(row["first_reported"]), date.fromisoformat(row["last_reported"])
            items[norm_name(row["organisation"])] = {
                **row,
                "check": list(row["check"]),
                "reasons": list(row["reasons"]),
                "reports": [dict(r) for r in row["reports"]],
            }
        except (KeyError, TypeError, ValueError):
            continue  # a malformed hand edit loses that row, not the run
    for c in fresh:
        if c.kind != "news" or not c.signals.get("incident"):
            continue
        day = c.date_disclosed.isoformat()
        for victim in c.victims:
            name = victim["name"]
            why, check = reasons(c, name)
            if not why:
                continue
            item = items.setdefault(
                norm_name(name),
                {
                    "organisation": name,
                    "first_reported": day,
                    "last_reported": day,
                    "check": [],
                    "reasons": [],
                    "reports": [],
                },
            )
            item["first_reported"] = min(item["first_reported"], day)
            item["last_reported"] = max(item["last_reported"], day)
            item["check"] = sorted({*item["check"], *check}, key=lambda x: int(x[1:]))
            item["reasons"] += [w for w in why if w not in item["reasons"]]
            if c.url not in {r["url"] for r in item["reports"]} and len(item["reports"]) < MAX_REPORTS:
                item["reports"].append({"outlet": c.signals.get("outlet"), "date": day, "url": c.url})
    oldest = (now - timedelta(days=LISTED_DAYS)).date().isoformat()
    kept = [
        i
        for i in items.values()
        if i["last_reported"] >= oldest
        and not _covered(i["organisation"], date.fromisoformat(i["last_reported"]), entries)
    ]
    kept.sort(key=lambda i: i["organisation"].lower())
    kept.sort(key=lambda i: i["last_reported"], reverse=True)
    return {
        "disclaimer": DISCLAIMER,
        "generated_at": iso(now),
        "kept_days": LISTED_DAYS,
        "items": kept[:MAX_ITEMS],
    }
