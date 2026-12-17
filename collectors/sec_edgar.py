"""SEC EDGAR full-text search -> C7 candidates (Form 8-K Item 1.05).

The SEC requires a User-Agent that names the requester and gives a contact
address. Set it in the SEC_USER_AGENT secret, for example
"cyber-incident-ledger security@example.org". Without it the collector skips.

Amended filings (8-K/A) are kept with a 400-day match window so they join the
original filing's entry instead of creating a new one.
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
UA_RE = re.compile(r"^[\w .()/+-]{3,80} [\w.+-]+@[\w-]+(\.[\w-]+)+$")


def company_name(display: str) -> str:
    """'AMGEN INC  (AMGN)  (CIK 0000318154)' -> 'Amgen Inc'."""
    name = re.sub(r"\s*\((CIK \d+|[A-Z0-9.\-, ]{1,20})\)", "", display or "").strip()
    name = re.sub(r"\s*/[A-Za-z]{2,3}/?\s*$", "", clean_text(name, 100))  # state suffix: /DE/
    if name.isupper():
        small = {"OF", "AND", "THE", "FOR"}
        name = " ".join(w.lower() if w in small else w.capitalize() for w in name.split())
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
                "forms": "8-K,8-K/A",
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
                company = company_name((src.get("display_names") or [""])[0])
                if not company:
                    continue
                amended = str(src.get("form", "")).upper().endswith("/A")
                state = (src.get("biz_states") or [None])[0]
                sector = sector_from_sic((src.get("sics") or [None])[0])
                summary = (
                    f"{company} told the US Securities and Exchange Commission about a material "
                    f"cybersecurity incident in a Form 8-K{'/A' if amended else ''} filed "
                    f"{human_date(filed)} under Item 1.05, the rule for material incidents."
                )
                out.append(
                    Candidate(
                        source=self.config.name,
                        tier=2,
                        kind="regulatory-filing",
                        url=url,
                        source_title=f"SEC Form 8-K{'/A' if amended else ''} (Item 1.05): {company}",
                        title=f"{company} discloses material cybersecurity incident",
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
        self.items_seen = seen
        return out
