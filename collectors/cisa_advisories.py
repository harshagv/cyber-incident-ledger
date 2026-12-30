"""CISA cybersecurity advisories (RSS) -> C3 / C6 candidates.

The RSS feed only holds the latest ~10 advisories. For a backfill
(context["backfill"] is true) we also read CISA's sitemap, pick the joint
advisory pages (/news-events/cybersecurity-advisories/aaYY-DDDx) whose id date
falls inside the lookback window, and read each page's title and text.

CISA's robots.txt asks for 60 seconds between requests, so a backfill reads a few pages at a time;
run it again for the next ones.
"""

from __future__ import annotations

import re
from datetime import date, timedelta

from defusedxml import ElementTree as SafeET

from .base import check_format, clean_text
from .gov_feed import GovFeedCollector

SITEMAP = "https://www.cisa.gov/default/sitemap.xml"
AA_URL = re.compile(r"^https://www\.cisa\.gov/news-events/cybersecurity-advisories/aa(\d{2})-(\d{3})[a-z]$")
MAX_PAGES = 7  # one a minute, within the time a source is given


def date_from_aa(url: str) -> date | None:
    """aa25-022a -> 22nd day of 2025."""
    m = AA_URL.match(url)
    if not m:
        return None
    year, doy = 2000 + int(m.group(1)), int(m.group(2))
    if not 1 <= doy <= 366:
        return None
    return date(year, 1, 1) + timedelta(days=doy - 1)


def page_item(url: str, html_bytes: bytes) -> dict:
    text = html_bytes.decode("utf-8", "replace")
    title = re.search(r'<meta property="og:title" content="([^"]+)"', text) or re.search(
        r"<title>([^<]+)</title>", text
    )
    main = re.search(r"<main\b.*?</main>", text, re.S)
    body = re.sub(r"<(script|style)\b.*?</\1>", " ", main.group(0) if main else text, flags=re.S)
    name = clean_text(title.group(1), 200) if title else ""
    name = re.sub(r"\s*\|\s*CISA\s*$", "", name)
    return {"title": name, "link": url, "date": date_from_aa(url), "text": body[:200000]}


STOP_RANSOMWARE = re.compile(r"^#StopRansomware:\s*(?P<name>[\w .&-]{2,40}?)(\s+Ransomware)?\s*$", re.I)


class SourceCollector(GovFeedCollector):
    agency = "CISA"
    country = "US"

    def named_actors(self, title: str, url: str) -> list[dict]:
        m = STOP_RANSOMWARE.match(title)
        if not m:
            return []
        return [
            {
                "name": m.group("name").strip(),
                "aliases": [],
                "attribution_source_url": url,
                "confidence": "high",
            }
        ]

    def fetch(self, fetcher):
        feed = fetcher.get(self.config.url).content
        check_format(feed, "rss")
        if not self.context.get("backfill"):
            return {"feed": feed, "pages": []}
        sm = fetcher.get(SITEMAP, max_bytes=20_000_000).content
        check_format(sm, "sitemap")
        known = set(self.context.get("known_urls") or ())
        urls = []
        for loc in SafeET.fromstring(sm).iter("{http://www.sitemaps.org/schemas/sitemap/0.9}loc"):
            u = (loc.text or "").strip()
            d = date_from_aa(u)
            if d and self.in_window(d) and u not in known:
                urls.append(u)
        pages = []
        for u in sorted(set(urls))[:MAX_PAGES]:
            pages.append((u, fetcher.get(u).content))
        return {"feed": feed, "pages": pages}

    def parse(self, payload):
        if isinstance(payload, (bytes, bytearray)):
            payload = {"feed": payload, "pages": []}
        out = super().parse(payload["feed"])
        seen = {c.url for c in out}
        extra = [page_item(u, body) for u, body in payload["pages"]]
        self.items_seen += len(extra)
        out += [c for c in self.candidates_from_items(extra) if c.url not in seen]
        return out
