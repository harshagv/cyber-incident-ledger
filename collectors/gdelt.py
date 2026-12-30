"""GDELT DOC 2.0 -> leads from news sites around the world (Tier 3).

GDELT indexes news in about 65 languages and machine-translates it, so English search terms also
find local and regional reports that no security outlet carries. It is the only source here that
is searched; every other one is read from start to finish.

* Results are leads only. They reach the review list, and never attach to an entry as a source,
  because the outlets were not chosen or checked one by one.
* The answer is a list of links and titles. A title must itself describe an incident, since a
  page can match on a passing mention. Titles are read in memory and never stored.
* An answer holds at most 250 articles, so a busy day is read in steps, each ending where the one
  before stopped. The searches take turns, newest articles first, and always go back two nights,
  so what one night could not read is tried again the next. The number of requests and the time
  spent are capped. When a search stops early the source says so.
* GDELT asks for one request every five seconds and refuses some requests even then, more often
  from shared addresses. Refusals are waited out. The run never depends on this source.
"""

from __future__ import annotations

import re
import time
from collections import deque
from datetime import UTC, datetime, timedelta

from . import signals as sig
from .base import Candidate, Collector, SourceError, clean_text, human_date, load_json, safe_url
from .news_rss import describe, title_phrase

PAGE = 250
MAX_REQUESTS = 9
MAX_SECONDS = 330
DEFAULT_HOURS = 48  # always at least two nights
MAX_HOURS = 96
OVERLAP = timedelta(hours=2)  # articles are indexed a little after they appear

QUERIES = {
    "incidents": '("cyber attack" OR cyberattack OR "cyber incident" OR "cybersecurity incident" OR '
    '"cyber security incident" OR "data breach" OR "security breach" OR ransomware)',
    "access and data theft": '("unauthorised access" OR "unauthorized access" OR "stolen credentials" OR '
    '"account takeover" OR "social engineering" OR "data theft" OR "customer data") '
    "(hackers OR hacker OR cyber OR phishing)",
    "suppliers and shutdowns": '("third-party provider" OR "third party provider" OR "supply chain attack" '
    'OR "systems offline" OR "network shut down" OR "service disruption") (hackers OR cyber OR breach)',
}


def tidy(title: str) -> str:
    """GDELT puts spaces around punctuation and appends the site's name."""
    text = clean_text(title, 300)
    text = re.sub(r"\s+([,.:;?!%])", r"\1", text)
    text = re.sub(r"(\d)([,.]) (\d)", r"\1\2\3", text)
    text = re.sub(r"\s+-\s+(?=(driven|based|party|attack|security|enabled|powered)\b)", "-", text)
    return clean_text(re.sub(r"\s+[|–—]\s+[^|–—]{2,40}$", "", text), 200)  # noqa: RUF001


def seen_at(article: dict) -> datetime | None:
    try:
        return datetime.strptime(str(article.get("seendate")), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


class SourceCollector(Collector):
    def fetch(self, fetcher):
        since = self.last_ok()
        # at least DEFAULT_HOURS, so that a search refused one night is made up for the next
        start = self.now - timedelta(hours=DEFAULT_HOURS)
        if since:
            start = max(min(start, since - OVERLAP), self.now - timedelta(hours=MAX_HOURS))
        deadline = time.monotonic() + MAX_SECONDS
        found, used, failures = [], 0, []
        # one page of each search in turn, newest first: if time runs out, only older pages are lost
        waiting = deque((name, query, self.now) for name, query in QUERIES.items())
        while waiting:
            name, query, end = waiting.popleft()
            if used >= MAX_REQUESTS or time.monotonic() > deadline:
                read = "not run" if end == self.now else f"nothing read before {end:%d %b %H:%M} UTC"
                self.warnings.append(f"search '{name}' stopped early: {read}")
                continue
            used += 1
            try:
                page = self.search(fetcher, query, start, end)
            except SourceError as exc:
                failures.append(str(exc))
                self.warnings.append(f"search '{name}' failed: {exc}")
                continue
            found += page
            oldest = min((t for t in map(seen_at, page) if t), default=None)
            if len(page) >= PAGE and oldest and start < oldest < end:
                waiting.append((name, query, oldest))
        if failures and not found:
            raise SourceError(failures[0])
        return found

    def search(self, fetcher, query: str, start: datetime, end: datetime) -> list[dict]:
        params = {
            "query": query,
            "mode": "ArtList",
            "maxrecords": str(PAGE),
            "format": "json",
            "sort": "DateDesc",
            "startdatetime": f"{start:%Y%m%d%H%M%S}",
            "enddatetime": f"{end:%Y%m%d%H%M%S}",
        }
        body = fetcher.get(self.config.url, params=params).content
        if not body.strip():
            return []
        data = load_json(body)
        rows = data.get("articles") or [] if isinstance(data, dict) else []
        return [a for a in rows if isinstance(a, dict)]

    def parse(self, payload: list[dict]) -> list[Candidate]:
        self.items_seen = len(payload)
        times = [t for t in map(seen_at, payload) if t]
        self.oldest_item = min(times, default=None)
        blocked = frozenset(self.context.get("tracker_sites") or ())
        out, urls, titles = [], set(), set()
        for a in payload:
            headline, url, when = tidy(a.get("title")), safe_url(a.get("url")), seen_at(a)
            site = clean_text(a.get("domain"), 80).lower()
            if not headline or not url or not when or not site:
                self.skipped["incomplete search result"] += 1
                continue
            if any(site == b or site.endswith(f".{b}") for b in blocked):
                self.skipped["a tracker's page"] += 1
                continue
            same = re.sub(r"\W+", "", headline.lower())
            if url in urls or same in titles:  # one agency story on many sites is one report
                self.skipped["repeats another search result"] += 1
                continue
            urls.add(url)
            titles.add(same)
            if not self.in_window(when.date()):
                self.skipped["outside the date window"] += 1
                continue
            if not sig.INCIDENT.search(headline):
                self.skipped["not about an incident"] += 1
                continue
            victims = sig.victims_from_headline(headline)
            if not victims:
                self.reject(url, when.date(), headline, sig.NO_NAME, log=True, outlet=site)
                continue
            out.append(self.lead(headline, url, when.date(), site, victims))
        return out

    def lead(self, headline: str, url: str, day, site: str, victims: list[str]) -> Candidate:
        victim = " and ".join(victims)
        types = sig.incident_types(headline, nation=sig.nation_of(headline))
        records = sig.records_estimate(headline)
        outage = bool(sig.OUTAGE.search(headline))
        sectors = sig.sectors_in(headline)
        return Candidate(
            source=self.config.name,
            tier=3,
            kind="news",
            url=url,
            source_title=f"{site} report ({human_date(day)})",
            title=clean_text(f"{victim} {title_phrase(types)}", 140),
            date_disclosed=day,
            summary=f"{site} reported on {human_date(day)} {describe(victim, types, records, outage)}. "
            f"Not yet confirmed by an authoritative source.",
            victims=[
                {
                    "name": v,
                    "sector": sectors[0] if sectors else "other",
                    "country_iso2": sig.country_of(v, headline),
                }
                for v in victims
            ],
            incident_types=types,
            cves=[],
            records_affected=records,
            status="alleged",
            role="discovery",
            signals={
                "outlet": site,
                "records_claimed": records,
                "outage": outage,
                "sectors": sectors,
                "nation_state": None,
                "match_text": headline,
                "headline": "",
                "incident": True,
                "how": sig.how_it_happened(headline),
                "official_url": None,
                "origin": sig.origin_of(headline, site),
                "disclosed": bool(sig.DISCLOSED.search(headline)),
                "region": None,
                "country": sig.country_of(victim, headline),
                "lead_only": True,
            },
            key=f"news:{url}",
        )
