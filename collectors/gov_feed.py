"""Shared logic for government advisory feeds (C3, C6).

An advisory becomes a *primary* candidate when it describes an active campaign,
exploitation or a compromise (keyword signals on its title and description).
Advisories that only mention CVEs become *corroboration* candidates: they add a
Tier 1 source to an entry that shares a CVE, but never create one.

The feed description is read in memory for signals and CVE ids and then
discarded. Titles from government advisories are kept as the source title; the
entry summary is generated from a template.
"""

from __future__ import annotations

import re
from datetime import date

import feedparser

from . import signals as sig
from .base import (
    Candidate,
    Collector,
    FormatMismatch,
    check_format,
    clean_text,
    extract_cves,
    human_date,
    parse_date,
    safe_url,
)


class GovFeedCollector(Collector):
    #: Short agency name used in summaries ("CISA", "NCSC-UK" ...)
    agency = "Agency"
    #: ISO country of the agency, used only as context for summaries
    country: str | None = None
    #: extra per-agency exclusions on the title
    exclude: re.Pattern | None = None

    def parse(self, payload) -> list[Candidate]:
        payloads = payload if isinstance(payload, list) else [payload]
        items = []
        for body in payloads:
            check_format(body, self.config.format)
            feed = feedparser.parse(body, sanitize_html=True, resolve_relative_uris=False)
            if feed.bozo and not feed.entries:
                raise FormatMismatch(f"unparseable feed: {type(feed.bozo_exception).__name__}")
            for e in feed.entries:
                items.append(
                    {
                        "title": e.get("title"),
                        "link": e.get("link"),
                        "date": e.get("published_parsed")
                        or e.get("updated_parsed")
                        or e.get("dc_date")
                        or e.get("published")
                        or e.get("updated"),
                        "text": e.get("summary") or e.get("description") or "",
                    }
                )
        self.items_seen = len(items)
        return self.candidates_from_items(items)

    # Items are plain dicts so the CISA sitemap backfill can reuse this path.
    def candidates_from_items(self, items: list[dict]) -> list[Candidate]:
        out, seen_urls = [], set()
        for item in items:
            c = self.candidate_from_item(item)
            if c and c.url not in seen_urls:
                seen_urls.add(c.url)
                out.append(c)
        return out

    def candidate_from_item(self, item: dict) -> Candidate | None:
        source_title = clean_text(item.get("title"), 160)
        # agencies publish some advisories twice, as the advisory and as an "Executive Summary"
        title = self.clean_title(re.sub(r"^Executive Summary\s*[:\-\u2013]\s*", "", source_title, flags=re.I))
        url = safe_url(item.get("link"))
        published = parse_date(item.get("date"))
        if not title or not url or not self.in_window(published):
            return None
        if self.exclude and self.exclude.search(title):
            return None
        body = clean_text(item.get("text"), 20000)
        text = f"{title}. {body}"
        cves = extract_cves(text)[:50]
        routine = bool(sig.ROUTINE.search(title))
        active = bool(sig.ACTIVE.search(title)) or bool(sig.EXPLOITED.search(body))
        nation = sig.nation_of(title) or sig.nation_of(body[:3000], strict=True)
        if self.criminal_title(title):
            nation = None  # #StopRansomware advisories describe criminal groups
        if routine and not nation:
            active = False
        if not active and not cves:
            return None
        # the headline says what the advisory is about; the body mentions much else
        types = sig.incident_types(title, nation=nation)
        if types == ["other"]:
            types = sig.incident_types(text[:5000], nation=nation)
        actors = self.named_actors(title, url)
        if nation:
            actors.append(
                {
                    "name": f"{nation} state-sponsored actors",
                    "aliases": [],
                    "attribution_source_url": url,
                    "confidence": "high",
                }
            )
        return Candidate(
            source=self.config.name,
            tier=1,
            kind="government-advisory",
            url=url,
            source_title=source_title,
            title=clean_text(title, 140),
            date_disclosed=published,
            summary=self.summary(title, published, types, nation),
            article=body,
            incident_types=types,
            threat_actors=actors,
            cves=cves,
            role="primary" if active else "corroboration",
            signals={
                "active_campaign": active,
                "nation_state": nation,
                "agency": self.agency,
                "match_text": text[:5000],  # in memory only, for actor matching
                "outage": bool(sig.OUTAGE.search(text[:5000])),
                "sectors": sig.sectors_in(text[:5000]),
            },
            key=f"{self.config.name}:{url}",
        )

    def criminal_title(self, title: str) -> bool:
        return title.lower().startswith("#stopransomware")

    def clean_title(self, title: str) -> str:
        """Agency-specific tidy-up of the entry title (the source title is kept as is)."""
        return title

    def named_actors(self, title: str, url: str) -> list[dict]:
        """Actors the advisory names in its title (beyond nation-state wording)."""
        return []

    def summary(self, title: str, published: date, types: list[str], nation: str | None) -> str:
        what = {
            "ransomware": "ransomware activity",
            "espionage": "a state-linked intrusion campaign",
            "supply-chain": "a supply-chain compromise",
            "exploited-vulnerability": "active exploitation of a vulnerability",
            "wiper": "destructive malware",
            "ddos": "denial-of-service attacks",
            "data-breach": "a compromise involving data theft",
        }
        focus = next((what[t] for t in types if t in what), "malicious cyber activity")
        topic = clean_text(title, 140).rstrip(".")
        parts = [f"{self.agency} published an advisory on {human_date(published)} about {focus}: “{topic}”."]
        if nation:
            parts.append(f"The advisory attributes the activity to {nation}-linked actors.")
        text = " ".join(parts)
        words = text.split()
        if len(words) > 50:  # very long titles: drop the quoted topic
            text = (f"{self.agency} published an advisory on {human_date(published)} about {focus}.") + (
                f" It attributes the activity to {nation}-linked actors." if nation else ""
            )
        return text
