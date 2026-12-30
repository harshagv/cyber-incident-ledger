"""Have I Been Pwned breaches list -> C1 candidates.

Keeps breaches of at least 1,000,000 accounts that HIBP loaded inside the
window. Skips fabricated, spam-list, malware, stealer-log, retired and
sensitive breaches. Unverified breaches enter as alleged.

HIBP does not record when a breach was first disclosed, so date_disclosed is
the date HIBP added it (often the date it became public) and date_occurred is
HIBP's breach date. Data from HIBP is CC BY 4.0; every entry links back.
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlsplit

from .base import (
    Candidate,
    Collector,
    FormatMismatch,
    clean_text,
    human_date,
    load_json,
    parse_date,
    safe_url,
)

MIN_RECORDS = 1_000_000
SKIP_FLAGS = ("IsFabricated", "IsSpamList", "IsMalware", "IsStealerLog", "IsRetired", "IsSensitive")


def _join(items: list[str]) -> str:
    items = [i.lower() for i in items]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


class SourceCollector(Collector):
    def parse(self, payload: bytes) -> list[Candidate]:
        breaches = load_json(payload)
        if not isinstance(breaches, list) or (breaches and "PwnCount" not in breaches[0]):
            raise FormatMismatch("HIBP: expected a list of breaches")
        self.items_seen = len(breaches)
        out = []
        for b in breaches:
            added = parse_date(b.get("AddedDate"))
            count = b.get("PwnCount")
            if not self.in_window(added) or not isinstance(count, int) or count < MIN_RECORDS:
                continue
            flags = [f for f in SKIP_FLAGS if b.get(f)]
            if flags:
                self.skipped["flagged by Have I Been Pwned: " + ", ".join(f[2:].lower() for f in flags)] += 1
                continue
            name = clean_text(b.get("Name"), 80)
            # HIBP disambiguates repeat breaches as "Name (2026)"; the year is not part of the name
            title = re.sub(r"\s*\(\d{4}\)$", "", clean_text(b.get("Title"), 100)) or name
            occurred = parse_date(b.get("BreachDate"))
            classes = [clean_text(c, 40) for c in (b.get("DataClasses") or [])[:3]]
            verified = bool(b.get("IsVerified"))
            summary = (
                f"Have I Been Pwned added a breach of {title} covering {count:,} accounts on "
                f"{human_date(added)}"
                + (f"; exposed data included {_join(classes)}" if classes else "")
                + (f". The breach dates from {human_date(occurred)}." if occurred else ".")
                + ("" if verified else " HIBP has not verified this breach.")
            )
            extra = []
            disclosure = safe_url(b.get("DisclosureUrl"))
            domain = clean_text(b.get("Domain"), 100).lower()
            if disclosure:
                host = (urlsplit(disclosure).hostname or "").lower()
                own = bool(domain) and (host == domain or host.endswith("." + domain))
                extra.append(
                    {
                        "name": f"{title} disclosure" if own else f"Disclosure report: {title}",
                        "url": disclosure,
                        "tier": 2 if own else 3,
                        "kind": "victim-statement" if own else "news",
                    }
                )
            out.append(
                Candidate(
                    source=self.config.name,
                    tier=2,
                    kind="breach-dataset",
                    url=f"https://haveibeenpwned.com/Breach/{quote(name)}",
                    source_title=f"Have I Been Pwned: {title}",
                    title=f"{title} data breach",
                    date_disclosed=added,
                    date_occurred=occurred.isoformat() if occurred else None,
                    summary=summary,
                    victims=[{"name": title, "sector": "other", "country_iso2": None}],
                    incident_types=["data-breach"],
                    records_affected=count,
                    status="confirmed" if verified else "alleged",
                    extra_sources=extra,
                    signals={"domain": domain},
                    key=f"hibp:{name}",
                )
            )
        return out
