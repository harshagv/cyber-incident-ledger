"""SEC EDGAR full-text search -> C7 candidates (Form 8-K Item 1.05).

The SEC requires a User-Agent that names the requester and gives a contact
address. Set it in the SEC_USER_AGENT secret, for example
"cyber-incident-ledger security@example.org". Without it the collector skips.

The search is asked for form 8-K alone, which returns the amended filings (8-K/A) too. Asked for
"8-K,8-K/A" it returns only the amended ones: until 31 December 2026 that hid every original filing.

One incident is often filed about several times. Amended filings get a 400-day match window so they
join the original's entry, and an original gets a window that reaches the company's other filings
about the same event, or within UPDATE_DAYS of it, whichever of them made the entry.
"""

from __future__ import annotations

import re

from .base import (
    Candidate,
    Collector,
    FormatMismatch,
    SkipSource,
    clean_text,
    human_date,
    load_json,
    parse_date,
)
from .sectors import US_STATES, sector_from_sic

PAGE = 100
MAX_PAGES = 20
# Companies also report news of an incident in a second Form 8-K instead of an amended one: "as
# previously disclosed on August 21". Seen 20 and 42 days after the first.
UPDATE_DAYS = 60
# By CIK: names EDGAR has only in capitals, and filers the news calls something else.
NAMES = {
    880266: "AGCO Corp",
    914156: "UFP Technologies Inc",
    1652044: "Alphabet Inc. (Google)",
}
UA_RE = re.compile(r"^[\w .()/+-]{3,80} [\w.+-]+@[\w-]+(\.[\w-]+)+$")


def company_name(display: str) -> str:
    """'AMGEN INC  (AMGN)  (CIK 0000318154)' -> 'Amgen Inc'."""
    name = re.sub(r"\s*\((CIK \d+|[A-Z0-9.\-, ]{1,80})\)", "", display or "").strip()  # and tickers
    name = re.sub(r"\s*/[A-Za-z]{2,3}/?\s*$", "", clean_text(name, 100))  # state suffix: /DE/
    if re.sub(r",? Inc\.?$", "", name).isupper():
        small = {"OF", "AND", "THE", "FOR"}
        name = " ".join(
            w.lower() if w in small else "".join(p.capitalize() for p in re.split(r"([/-])", w))
            for w in name.split()
        )
        name = re.sub(r"\b(Llc|Plc|Lp|Sa|Ag|Nv|Se)\b", lambda m: m.group(0).upper(), name)
    return name


class SourceCollector(Collector):
    def extra_headers(self) -> dict:
        ua = (self.env.get(self.config.key_env or "") or "").strip()
        return {"User-Agent": ua} if ua else {}

    def fetch(self, fetcher):
        ua = (self.env.get(self.config.key_env or "") or "").strip()
        if not UA_RE.match(ua):
            raise SkipSource("SEC_USER_AGENT is not set (needs 'name contact@address')")
        pages, start = [], 0
        for _ in range(MAX_PAGES):
            params = {
                "q": '"Item 1.05"',
                "forms": "8-K",  # with "8-K/A" added, only amended filings come back
                "dateRange": "custom",
                "startdt": self.since.isoformat(),
                "enddt": self.now.date().isoformat(),
                "from": start,
            }
            page = load_json(fetcher.get(self.config.url, params=params).content)
            pages.append(page)
            total = ((page.get("hits") or {}).get("total") or {}).get("value", 0)
            start += PAGE
            if start >= total:
                break
        return pages

    def parse(self, payload) -> list[Candidate]:
        pages = payload if isinstance(payload, list) else [load_json(payload)]
        out, seen, adsh_seen = [], 0, set()
        events: dict[str, tuple] = {}  # accession number -> company, date of the event
        for page in pages:
            if isinstance(page, (bytes, str)):
                page = load_json(page)
            hits = (page.get("hits") or {}).get("hits")
            if not isinstance(hits, list):
                raise FormatMismatch("EDGAR search: missing hits.hits")
            for hit in hits:
                seen += 1
                src = hit.get("_source") or {}
                if "1.05" not in (src.get("items") or []):
                    continue
                adsh = str(src.get("adsh") or "")
                if not re.fullmatch(r"\d{10}-\d{2}-\d{6}", adsh) or adsh in adsh_seen:
                    continue
                adsh_seen.add(adsh)
                filed = parse_date(src.get("file_date"))
                if not self.in_window(filed):
                    continue
                ciks = src.get("ciks") or []
                if not ciks or not str(ciks[0]).isdigit():
                    continue
                cik = int(ciks[0])
                filename = str(hit.get("_id", "")).split(":", 1)[-1]
                if not re.fullmatch(r"[\w.\-]{1,120}", filename):
                    filename = ""
                url = (
                    f"https://www.sec.gov/Archives/edgar/data/{cik}/{adsh.replace('-', '')}/{filename}"
                    if filename
                    else f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}&type=8-K"
                )
                company = NAMES.get(cik) or company_name((src.get("display_names") or [""])[0])
                if not company:
                    continue
                events[adsh] = (cik, str(src.get("period_ending") or ""))
                amended = str(src.get("form", "")).upper().endswith("/A")
                state = (src.get("biz_states") or [None])[0]
                sector = sector_from_sic((src.get("sics") or [None])[0])
                summary = (
                    f"{company} told the US Securities and Exchange Commission about a "
                    f"cybersecurity incident in a Form 8-K{'/A' if amended else ''} filed on "
                    f"{human_date(filed)} under Item 1.05, the item for material incidents."
                )
                out.append(
                    Candidate(
                        source=self.config.name,
                        tier=2,
                        kind="regulatory-filing",
                        url=url,
                        source_title=f"SEC Form 8-K{'/A' if amended else ''} (Item 1.05): {company}",
                        title=f"{company} discloses cybersecurity incident",
                        date_disclosed=filed,
                        summary=summary,
                        victims=[
                            {
                                "name": company,
                                "sector": sector,
                                "country_iso2": "US" if state in US_STATES else None,
                            }
                        ],
                        incident_types=["other"],
                        signals={"regulator": "SEC", "cik": cik, "amended": amended},
                        role="primary",
                        match_window_days=400 if amended else 7,
                        key=f"sec:{adsh}",
                    )
                )
        for c in out:
            if not c.signals["amended"]:
                c.match_window_days = self.reach(c, out, events)
        if out and all(c.signals["amended"] for c in out):
            self.warnings.append("the search returned amended filings only; the originals are missing")
        self.items_seen = seen
        return out

    @staticmethod
    def reach(filing: Candidate, filings: list[Candidate], events: dict[str, tuple]) -> int:
        """Days from an original filing to the company's furthest filing about the same incident."""
        cik, event = events[filing.key.removeprefix("sec:")]
        days = 7
        for other in filings:
            other_cik, other_event = events[other.key.removeprefix("sec:")]
            gap = abs((other.date_disclosed - filing.date_disclosed).days)
            if other_cik == cik and (gap <= UPDATE_DAYS or (event and event == other_event)):
                days = max(days, gap)
        return days
