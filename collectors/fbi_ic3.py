"""FBI cybersecurity advisories, listed by year on ic3.gov -> C6 candidates.

Many are joint advisories by CISA, the FBI and agencies in other countries, the ACSC and NCSC-UK
among them, so this list also covers most of what CISA publishes. It gives a title, a date and a
PDF, which is linked and never read. An advisory that names no state behind the activity therefore
only adds a source to an entry that is already there.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

from .base import FormatMismatch, SourceError, check_format, clean_text
from .gov_feed import GovFeedCollector

_ITEM = re.compile(
    r'<li class="usa-collection__item">(.*?)(?=<li class="usa-collection__item">|</main>|\Z)', re.S
)
_LINK = re.compile(
    r'<a\b[^>]*class="[^"]*usa-collection__heading[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.S
)
_DATE = re.compile(r'<time\b[^>]*datetime="(\d{4}-\d{2}-\d{2})')
REISSUED_DAYS = 400  # an updated advisory is listed again, under the same title and a new date


class SourceCollector(GovFeedCollector):
    agency = "FBI"
    country = "US"

    def fetch(self, fetcher):
        pages, failed = [], None
        for year in range(self.now.year, self.since.year - 1, -1):
            try:
                pages.append(fetcher.get(f"{self.config.url}/{year}").content)
            except SourceError as exc:
                failed = exc
                self.warnings.append(f"the {year} list could not be read: {exc}")
        if not pages:
            raise failed
        return pages

    def parse(self, payload):
        items = []
        for page in payload:
            check_format(page, "html")
            for row in _ITEM.findall(page.decode("utf-8", "replace")):
                link, day = _LINK.search(row), _DATE.search(row)
                if link and day:
                    url = urljoin(self.config.url, link[1])
                    items.append({"title": clean_text(link[2]), "link": url, "date": day[1], "text": ""})
        if not items:
            raise FormatMismatch("no advisories found on the page")
        self.items_seen = len(items)
        out = self.candidates_from_items(items)
        for c in out:
            c.match_window_days = REISSUED_DAYS
        return out
