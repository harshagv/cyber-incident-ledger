"""ENISA publications and news, discovered through the sitemap.

ENISA retired its RSS feeds. The sitemap lists every page with a lastmod date;
we keep /news/ and /publications/ pages modified inside the window and turn the
URL slug into a title. These are corroboration candidates only: they are
attached to an existing entry when the deduplicator matches their title.
"""

from __future__ import annotations

import re

from defusedxml import ElementTree as SafeET

from . import signals as sig
from .base import Candidate, Collector, check_format, clean_text, human_date, parse_date, safe_url

NS = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
KEEP = re.compile(r"^https://www\.enisa\.europa\.eu/(news|publications)/([a-z0-9-]+)$")


class SourceCollector(Collector):
    def parse(self, payload: bytes) -> list[Candidate]:
        check_format(payload, "sitemap")
        root = SafeET.fromstring(payload)
        out, seen = [], 0
        for node in root.iter(f"{NS}url"):
            seen += 1
            loc = (node.findtext(f"{NS}loc") or "").strip()
            m = KEEP.match(loc)
            modified = parse_date(node.findtext(f"{NS}lastmod"))
            if not m or not self.in_window(modified):
                continue
            title = clean_text(m.group(2).replace("-", " "), 140).capitalize()
            if not sig.ACTIVE.search(title) or sig.ROUTINE.search(title):
                continue
            url = safe_url(loc)
            out.append(
                Candidate(
                    source=self.config.name,
                    tier=1,
                    kind="government-advisory",
                    url=url,
                    source_title=f"ENISA: {title}",
                    title=title,
                    date_disclosed=modified,
                    summary=f"ENISA published material on {human_date(modified)} titled “{title}”.",
                    incident_types=sig.incident_types(title),
                    role="corroboration",
                    signals={"agency": "ENISA", "active_campaign": True, "match_text": title},
                    key=f"enisa:{loc}",
                )
            )
        self.items_seen = seen
        return out
