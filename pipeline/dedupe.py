"""Duplicate detection and merging.

Two records describe the same incident when any of these holds:

1. **Same source item**: the new record's main source URL is already attached
   to exactly one entry (re-running a collector is idempotent).
2. **Shared CVE**, disclosed within 30 days of each other (or the record's own
   wider window).
3. **Same victim**: a normalised victim name matches (rapidfuzz token-sort
   ratio >= 90, or an exact match of a name variant such as the brand in
   parentheses), they share an incident type (or one is typed "other"), and
   the disclosure dates are within +/-7 days (or the record's wider window,
   used for a company's related SEC filings and for VCDB). A news report may follow
   the entry by up to 30 days, because coverage of a large incident runs for weeks.
4. **Two US regulators**: one is a filing with the SEC and the other the same
   company's report to the health regulator (HHS), up to 200 days later.
5. **Same title**: normalised titles match (token-sort ratio >= 90) within
   +/-7 days, and the victims do not contradict each other. The FBI lists an
   advisory again when it updates it, so there the same title (>= 97) counts
   for up to 400 days.

Merging adds sources, keeps the earliest disclosure date, fills gaps, unions
lists and upgrades `alleged` to `confirmed` when a confirming record arrives.
It never downgrades a status and never touches `disputed`. Every merge is
written to data/merge_log.jsonl.
"""

from __future__ import annotations

import copy
import json
import re
from collections import defaultdict
from datetime import date
from pathlib import Path

from rapidfuzz import fuzz

from .normalise import Record, clamp, iso, name_variants, norm_name, norm_title, ordered

VICTIM_THRESHOLD = 90
TITLE_THRESHOLD = 90
REISSUED_THRESHOLD = 97
_UPDATE = re.compile(r"^Updated?(?: on| to)?:?\s+", re.I)
CVE_WINDOW_DAYS = 30
# Later news about a known incident. Matches DUPLICATE_WINDOW_DAYS in validate.py: a second
# entry for the same victim and type inside it would be refused as a duplicate anyway.
FOLLOW_UP_DAYS = 30
MAX_SOURCES = 30
MAX_NEWS_SOURCES = 5
# A US company tells the SEC within days of judging an incident material, but the health regulator
# only once it has counted the people affected: 43 to 177 days later in the five cases seen.
HHS_AFTER_SEC_DAYS = 200
HHS_PORTAL = "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf"
# URLs shared by many entries identify nothing
GENERIC_URLS = {HHS_PORTAL}
# The parent files with the SEC and a unit with HHS: "Example Inc", "Example Business Services LLC"
UNIT_WORDS = {"business", "services", "technologies", "technology", "solutions", "systems", "group", "health"}
NEWS_SUFFIX = "Not yet confirmed by an authoritative source."


def _d(s: str) -> date:
    return date.fromisoformat(s)


def days_apart(a: dict, b: dict) -> int:
    return abs((_d(a["date_disclosed"]) - _d(b["date_disclosed"])).days)


def victim_similarity(a: dict, b: dict) -> int:
    best = 0
    for va in a.get("victims", []):
        for vb in b.get("victims", []):
            xa, xb = name_variants(va["name"]), name_variants(vb["name"])
            if xa & xb:
                return 100
            for x in xa:
                for y in xb:
                    best = max(best, int(fuzz.token_sort_ratio(x, y)))
    return best


def types_compatible(a: dict, b: dict) -> bool:
    ta, tb = set(a.get("incident_types", [])), set(b.get("incident_types", []))
    return bool(ta & tb) or "other" in ta or "other" in tb


def _advisory(inc: dict) -> bool:
    return any(s["kind"] == "government-advisory" for s in inc["sources"])


def same_title(old: dict, new: dict, window: int) -> bool:
    """Titles that agree, within a week or, for an advisory listed again when updated, the window."""
    gap = days_apart(old, new)
    if not (_advisory(old) and _advisory(new)):
        alike = fuzz.token_sort_ratio(norm_title(old["title"]), norm_title(new["title"]))
        return gap <= 7 and alike >= TITLE_THRESHOLD
    a, b = (norm_title(_UPDATE.sub("", inc["title"])) for inc in (old, new))
    # "#StopRansomware: Akira Ransomware" and "#StopRansomware: Gunra Ransomware" are 90% alike
    strict = gap > 7 or a.startswith("stopransomware")
    return gap <= window and fuzz.token_sort_ratio(a, b) >= (
        REISSUED_THRESHOLD if strict else TITLE_THRESHOLD
    )


def _filed_with(inc: dict) -> set[str]:
    out = set()
    for s in inc.get("sources", []):
        if s["url"] == HHS_PORTAL:
            out.add("HHS")
        elif s["kind"] == "regulatory-filing" and s["url"].startswith("https://www.sec.gov/"):
            out.add("SEC")
    return out


def _company(name: str) -> str:
    words = norm_name(name).split()
    while len(words) > 1 and words[-1] in UNIT_WORDS:
        words.pop()
    return " ".join(words)


def two_regulators(old: dict, new: dict) -> bool:
    """True when one record is a company's SEC filing and the other its later report to HHS."""
    filed, by = _filed_with(old), _filed_with(new)
    if by == {"HHS"} and "SEC" in filed:
        sec, hhs = old, new
    elif by == {"SEC"} and "HHS" in filed:
        sec, hhs = new, old
    else:
        return False
    gap = (_d(hhs["date_disclosed"]) - _d(sec["date_disclosed"])).days
    if not -7 <= gap <= HHS_AFTER_SEC_DAYS:
        return False
    a, b = ({_company(v["name"]) for v in x.get("victims", [])} - {""} for x in (sec, hhs))
    return bool(a & b)


class Index:
    def __init__(self, entries: dict[str, dict]):
        self.entries = entries
        self.by_url: dict[str, set[str]] = defaultdict(set)
        self.by_cve: dict[str, set[str]] = defaultdict(set)
        self.by_victim: dict[str, set[str]] = defaultdict(set)
        for inc in entries.values():
            self.add(inc)

    def add(self, inc: dict) -> None:
        for s in inc.get("sources", []):
            self.by_url[s["url"]].add(inc["id"])
        for c in inc.get("cves", []):
            self.by_cve[c].add(inc["id"])
        for v in inc.get("victims", []):
            for n in name_variants(v["name"]):
                self.by_victim[n[:4]].add(inc["id"])

    def remove(self, inc: dict) -> None:
        for bucket in (self.by_url, self.by_cve, self.by_victim):
            for ids in bucket.values():
                ids.discard(inc["id"])

    def match(self, rec: Record, *, follow_up: bool = False) -> tuple[str, str] | None:
        """Return (entry_id, reason) for the best existing match, or None.

        `follow_up` lets a report match an entry disclosed up to FOLLOW_UP_DAYS before it.
        """
        new = rec.incident
        main_url = new["sources"][0]["url"] if new["sources"] else None
        if main_url and main_url not in GENERIC_URLS:
            hits = self.by_url.get(main_url, set())
            if len(hits) == 1:
                return next(iter(hits)), "same source item"

        window = max(rec.window, 7)
        cve_hits: dict[str, int] = defaultdict(int)
        for c in new.get("cves", []):
            for eid in self.by_cve.get(c, ()):
                cve_hits[eid] += 1
        for eid, _n in sorted(cve_hits.items(), key=lambda kv: -kv[1]):
            if days_apart(self.entries[eid], new) <= max(CVE_WINDOW_DAYS, rec.window):
                return eid, "shared CVE"

        candidates = set()
        for v in new.get("victims", []):
            for n in name_variants(v["name"]):
                candidates |= self.by_victim.get(n[:4], set())
        best: tuple[int, int, str] | None = None  # similarity, then closeness in time
        for eid in sorted(candidates):
            old = self.entries[eid]
            gap = (_d(new["date_disclosed"]) - _d(old["date_disclosed"])).days
            if two_regulators(old, new):
                return eid, f"the company's filings with two regulators, {abs(gap)} days apart"
            limit = max(window, FOLLOW_UP_DAYS) if follow_up and gap > 0 else window
            if abs(gap) > limit or not types_compatible(old, new):
                continue
            sim = victim_similarity(old, new)
            if sim >= VICTIM_THRESHOLD and (best is None or (sim, -abs(gap)) > best[:2]):
                best = (sim, -abs(gap), eid)
        if best:
            sim, closeness, eid = best
            late = f", follow-up {-closeness} days later" if -closeness > window else ""
            return eid, f"same victim ({sim}){late}"

        for eid, old in self.entries.items():
            if not same_title(old, new, window):
                continue
            if old.get("victims") and new.get("victims") and victim_similarity(old, new) < 70:
                continue
            return eid, "same title"
        return None


def _merge_list(old: list, new: list, key) -> tuple[list, bool]:
    seen = {key(x) for x in old}
    added = [x for x in new if key(x) not in seen]
    return old + added, bool(added)


def merge(existing: dict, rec: Record, now) -> list[str]:
    """Merge `rec` into `existing` in place. Returns the list of changed fields."""
    new = rec.incident
    before = copy.deepcopy(existing)
    one_company = two_regulators(existing, new)  # under two names: list it once
    changed: list[str] = []

    # sources (news capped)
    news_count = sum(1 for s in existing["sources"] if s["kind"] == "news")
    for s in new["sources"]:
        if any(s["url"] == o["url"] for o in existing["sources"]):
            continue
        if len(existing["sources"]) >= MAX_SOURCES:
            break
        if s["kind"] == "news":
            if news_count >= MAX_NEWS_SOURCES:
                continue
            news_count += 1
        existing["sources"].append(s)
        if "sources" not in changed:
            changed.append("sources")

    # earliest disclosure date
    if new["date_disclosed"] < existing["date_disclosed"] and rec.role != "corroboration":
        existing["date_disclosed"] = new["date_disclosed"]
        existing["date_precision"] = new["date_precision"]
        changed.append("date_disclosed")

    # status upgrade
    upgraded = False
    if existing["status"] == "alleged" and rec.candidate_status == "confirmed":
        existing["status"] = "confirmed"
        changed.append("status")
        upgraded = True

    # gaps and lists
    # news adds links, never facts: figures and dates come from official sources
    may_fill = rec.tier <= 2
    if (existing.get("records_affected") is None and new.get("records_affected") and may_fill) or (
        (new.get("records_affected") or 0) > (existing.get("records_affected") or 0)
        and rec.tier <= 2
        and rec.role == "primary"
    ):
        existing["records_affected"] = new["records_affected"]
        changed.append("records_affected")
    if existing.get("date_occurred") is None and new.get("date_occurred") and may_fill:
        existing["date_occurred"] = new["date_occurred"]
        changed.append("date_occurred")

    metrics = {m["id"]: m for m in existing.get("cve_metrics", [])}
    for m in new.get("cve_metrics", []):
        cur = metrics.setdefault(m["id"], {"id": m["id"]})
        for k, v in m.items():
            if v is not None and cur.get(k) is None:
                cur[k] = v
                if "cve_metrics" not in changed:
                    changed.append("cve_metrics")
    if metrics:
        existing["cve_metrics"] = [metrics[k] for k in sorted(metrics)]

    if rec.role != "corroboration":
        for field, key in (
            ("cves", lambda x: x),
            ("mitre_attack", lambda x: x),
            ("victims", lambda v: norm_name(v["name"])),
            ("affected_products", lambda p: (p["vendor"].lower(), p["product"].lower())),
            ("threat_actors", lambda a: a["name"].lower()),
        ):
            if field == "victims" and one_company:
                continue
            merged, did = _merge_list(existing.get(field, []), new.get(field, []), key)
            if did:
                existing[field] = merged
                changed.append(field)
        types, did = _merge_list(existing["incident_types"], new["incident_types"], lambda x: x)
        if did:
            if len(types) > 1 and "other" in types:
                types.remove("other")
            existing["incident_types"] = types
            changed.append("incident_types")

    # a news-written title and summary give way to a confirming source's own
    if upgraded and existing["impact_summary"].endswith(NEWS_SUFFIX):
        existing["impact_summary"] = new["impact_summary"]
        existing["title"] = new["title"]
        changed += ["impact_summary", "title"]

    if changed:
        clamp(existing)  # list caps can undo an addition; only real differences count
        changed = [f for f in changed if existing.get(f) != before.get(f)]
    if changed:
        existing["last_updated"] = iso(now)
        tidy = ordered(existing)
    else:
        tidy = before
    existing.clear()
    existing.update(tidy)
    return changed


class MergeLog:
    def __init__(self, path: Path, now):
        self.path, self.now, self.lines = path, now, []

    def write(self, action: str, entry_id: str, rec: Record | None = None, **extra) -> None:
        line = {"ts": iso(self.now), "action": action, "id": entry_id}
        if rec is not None:
            line["source"] = rec.origin
            line["source_url"] = rec.incident["sources"][0]["url"] if rec.incident["sources"] else None
        line.update(extra)
        self.lines.append(line)

    def flush(self) -> None:
        if not self.lines:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            for line in self.lines:
                fh.write(json.dumps(line, sort_keys=True, ensure_ascii=False) + "\n")
        self.lines = []
