"""Maine Attorney General breach notifications -> C1 / C7 candidates.

DISABLED in config/sources.yaml: the site answers 403 to scripts. Kept so it can be
switched back on if that changes. The list page links to one page per notice;
detail pages state the total number of people affected.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

from .base import (
    Candidate,
    Collector,
    FormatMismatch,
    check_format,
    clean_text,
    human_date,
    parse_date,
    safe_url,
)

MIN_RECORDS = 1_000_000
ROW = re.compile(
    r"<tr[^>]*>\s*<td[^>]*>\s*<a href=\"([^\"]+)\"[^>]*>(.*?)</a>\s*</td>\s*"
    r"<td[^>]*>(.*?)</td>",
    re.S | re.I,
)
TOTAL = re.compile(r"Total number of persons affected[^:]*:\s*</?[^>]*>?\s*([\d,]+)", re.I)
MAX_DETAIL = 60


def parse_list(html: bytes, base_url: str) -> list[dict]:
    check_format(html, "html")
    rows = []
    for href, name, reported in ROW.findall(html.decode("utf-8", "replace")):
        url = safe_url(urljoin(base_url, href))
        if url:
            rows.append({"url": url, "name": clean_text(name, 120), "date": parse_date(clean_text(reported))})
    return rows


def parse_detail(html: bytes) -> int | None:
    m = TOTAL.search(re.sub(r"\s+", " ", html.decode("utf-8", "replace")))
    return int(m.group(1).replace(",", "")) if m else None


class SourceCollector(Collector):
    def fetch(self, fetcher):
        rows = parse_list(fetcher.get(self.config.url).content, self.config.url)
        rows = [r for r in rows if self.in_window(r["date"])][:MAX_DETAIL]
        return {"rows": rows, "details": {r["url"]: fetcher.get(r["url"]).content for r in rows}}

    def parse(self, payload: dict) -> list[Candidate]:
        if not isinstance(payload, dict) or "rows" not in payload:
            raise FormatMismatch("maine_ag: unexpected payload")
        self.items_seen = len(payload["rows"])
        out = []
        for row in payload["rows"]:
            count = parse_detail(payload["details"].get(row["url"], b""))
            if not count or count < MIN_RECORDS or not self.in_window(row["date"]):
                continue
            out.append(
                Candidate(
                    source=self.config.name,
                    tier=2,
                    kind="regulatory-filing",
                    url=row["url"],
                    source_title=f"Maine AG breach notice: {row['name']}",
                    title=f"{row['name']} data breach",
                    date_disclosed=row["date"],
                    summary=f"{row['name']} notified the Maine Attorney General on {human_date(row['date'])} "
                    f"of a breach affecting {count:,} people in total.",
                    victims=[{"name": row["name"], "sector": "other", "country_iso2": "US"}],
                    incident_types=["data-breach"],
                    records_affected=count,
                    signals={"regulator": "Maine AG"},
                    key=f"maine:{row['url']}",
                )
            )
        return out
