"""Turn collector candidates into schema-shaped incident records.

A `Record` wraps the incident dict with pipeline-only metadata (signals, role,
match window) that is never written to disk.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime

from collectors.base import Candidate, clean_text, safe_url, word_cap

KEY_ORDER = [
    "id",
    "title",
    "date_disclosed",
    "date_occurred",
    "date_precision",
    "malicious",
    "victims",
    "affected_products",
    "incident_types",
    "threat_actors",
    "cves",
    "cve_metrics",
    "mitre_attack",
    "records_affected",
    "funds_stolen_usd",
    "impact_summary",
    "severity",
    "severity_override_reason",
    "status",
    "criteria_met",
    "sources",
    "first_seen",
    "last_updated",
]
LEGAL_SUFFIXES = {
    "inc",
    "incorporated",
    "corp",
    "corporation",
    "co",
    "company",
    "ltd",
    "limited",
    "llc",
    "plc",
    "lp",
    "llp",
    "group",
    "holdings",
    "holding",
    "pty",
    "sa",
    "ag",
    "gmbh",
    "nv",
    "bv",
    "se",
    "spa",
    "the",
    "kk",
    "oyj",
    "ab",
    "asa",
}
GENERIC_VICTIMS = re.compile(r"^(multiple|various|several|unnamed|unknown|numerous)\b", re.I)
STOPWORDS = {"the", "a", "an", "of", "in", "on", "for", "to", "and", "by", "with", "at", "via", "from"}


@dataclass
class Record:
    incident: dict
    signals: dict = field(default_factory=dict)
    role: str = "primary"
    window: int = 7
    origin: str = ""  # source name that created it
    candidate_status: str = "confirmed"
    tier: int = 3
    outlets: set = field(default_factory=set)
    held: bool = False  # a news report kept for later runs because no second outlet has it yet
    article: str = ""  # untrusted source text for the optional LLM summary; never stored

    @property
    def id(self) -> str:
        return self.incident["id"]


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def slugify(text: str, max_len: int = 60) -> str:
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    words = re.sub(r"[^a-z0-9]+", " ", text.lower()).split()
    out = ""
    for w in words:
        nxt = f"{out}-{w}" if out else w
        if len(nxt) > max_len:
            break
        out = nxt
    return out or "incident"


def make_id(date_disclosed: str, title: str, taken: set[str]) -> str:
    base = f"{date_disclosed[:7]}-{slugify(title)}"
    candidate, n = base, 2
    while candidate in taken:
        candidate = f"{base}-{n}"
        n += 1
    return candidate


def norm_name(name: str) -> str:
    text = unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode().lower()
    text = re.sub(r"\bd/b/a\b.*$", "", text)
    words = re.sub(r"[^a-z0-9]+", " ", text).split()
    while words and words[-1] in LEGAL_SUFFIXES:
        words.pop()
    while words and words[0] == "the":
        words.pop(0)
    return " ".join(words)


def name_variants(name: str) -> set[str]:
    """'Helpfeel Inc. (Gyazo)' -> {'helpfeel', 'gyazo', 'helpfeel gyazo'}; 'X d/b/a Y' -> {x, y}."""
    if not name or GENERIC_VICTIMS.match(name):
        return set()
    out = {norm_name(name)}
    for inner in re.findall(r"\(([^)]+)\)", name):
        out.add(norm_name(inner))
    out.add(norm_name(re.sub(r"\([^)]*\)", "", name)))
    m = re.search(r"\bd/b/a\b\s*(.+)$", name, re.I)
    if m:
        out.add(norm_name(m.group(1)))
    # "Department of Home Affairs" is usually just "Home Affairs" in the news; one-word
    # remainders ("Health", "Justice") are too common to identify anyone
    m = re.match(r"department of (?:the )?(\w+ \w+.*)$", norm_name(name))
    if m:
        out.add(m.group(1))
    return {v for v in out if len(v) >= 3}


def norm_title(title: str) -> str:
    words = re.sub(r"[^a-z0-9]+", " ", (title or "").lower()).split()
    return " ".join(w for w in words if w not in STOPWORDS)


def source_entry(name: str, url: str, tier: int, kind: str, now: datetime, title: str | None = None):
    url = safe_url(url)
    if not url:
        return None
    entry = {
        "name": clean_text(name, 120) or "Source",
        "url": url,
        "tier": int(tier),
        "kind": kind,
        "retrieved_at": iso(now),
    }
    if title:
        entry["title"] = clean_text(title, 200)
    return entry


# Schema maxItems; lists are trimmed to these before validation.
LIST_CAPS = {
    "victims": 50,
    "affected_products": 50,
    "threat_actors": 20,
    "cves": 100,
    "cve_metrics": 100,
    "mitre_attack": 50,
    "sources": 30,
}


def clamp(inc: dict) -> dict:
    for key, cap in LIST_CAPS.items():
        if isinstance(inc.get(key), list) and len(inc[key]) > cap:
            inc[key] = inc[key][:cap]
    for actor in inc.get("threat_actors", []):
        actor["aliases"] = actor.get("aliases", [])[:30]
    return inc


def ordered(inc: dict) -> dict:
    out = {k: inc[k] for k in KEY_ORDER if k in inc}
    out.update({k: v for k, v in inc.items() if k not in out})
    return out


def _dedupe_by(items: list[dict], key) -> list[dict]:
    seen, out = set(), []
    for item in items:
        k = key(item)
        if k and k not in seen:
            seen.add(k)
            out.append(item)
    return out


def to_record(c: Candidate, now: datetime, taken: set[str], source_titles: dict[str, str]) -> Record:
    src_name = source_titles.get(c.source, c.source)
    sources = [source_entry(c.source_title or src_name, c.url, c.tier, c.kind, now)]
    for extra in c.extra_sources:
        sources.append(source_entry(extra["name"], extra["url"], extra["tier"], extra["kind"], now))
    sources = _dedupe_by([s for s in sources if s], lambda s: s["url"])
    disclosed = c.date_disclosed.isoformat()
    title = clean_text(c.title, 140)
    victims = _dedupe_by(
        [
            {
                "name": clean_text(v["name"], 120),
                "sector": v.get("sector") or "other",
                "country_iso2": v.get("country_iso2"),
            }
            for v in c.victims
            if clean_text(v.get("name"))
        ],
        lambda v: norm_name(v["name"]),
    )
    types = list(dict.fromkeys(c.incident_types)) or ["other"]
    if len(types) > 1 and "other" in types:
        types.remove("other")
    inc = {
        "id": make_id(disclosed, title, taken),
        "title": title,
        "date_disclosed": disclosed,
        "date_occurred": c.date_occurred,
        "date_precision": c.date_precision,
        "victims": victims,
        "affected_products": _dedupe_by(
            c.affected_products, lambda p: (p["vendor"].lower(), p["product"].lower())
        ),
        "incident_types": types,
        "threat_actors": _dedupe_by(c.threat_actors, lambda a: a["name"].lower()),
        "cves": list(dict.fromkeys(c.cves)),
        "cve_metrics": [dict(m, id=k) for k, m in sorted(c.cve_metrics.items())],
        "mitre_attack": list(dict.fromkeys(c.mitre_attack)),
        "records_affected": c.records_affected,
        "impact_summary": word_cap(clean_text(c.summary, 400), 50),
        "severity": "notable",
        "status": c.status,
        "criteria_met": [],
        "sources": sources,
        "first_seen": iso(now),
        "last_updated": iso(now),
    }
    if not c.malicious:
        inc["malicious"] = False
    for k in ("affected_products", "cve_metrics", "mitre_attack"):
        if not inc[k]:
            del inc[k]
    clamp(inc)
    taken.add(inc["id"])
    outlets = {c.signals["outlet"]} if c.signals.get("outlet") else set()
    return Record(
        ordered(inc),
        signals=dict(c.signals),
        role=c.role,
        window=c.match_window_days,
        origin=c.source,
        candidate_status=c.status,
        tier=c.tier,
        outlets=outlets,
        article=c.article,
    )
