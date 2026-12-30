"""Reputable security news (RSS) -> leads and corroboration (Tier 3).

Rules from the README:

* We keep the headline, the link and facts we derive (victim organisation,
  incident type, a record count). Article text is read in memory for those
  signals and then thrown away. Summaries are generated from templates.
* News never creates an entry and never supplies a fact, however many outlets
  carry the story. A report attaches to an existing entry as a link, or becomes
  a lead for an editor (see pipeline/review.py).
* Every report that is not taken further is counted, and every report of an incident that is not
  taken further is recorded with the reason (see `Collector.reject`). Nothing is dropped silently.
* A feed that has rolled past the last successful run is read page by page where the site
  offers older pages (`max_pages`), and says so when it still does not reach back that far.
* `general_news: true` in config/sources.yaml marks an outlet that covers more than security; only
  its reports about an incident are read. `store_headline: false` marks one whose terms do
  not allow reuse of its content: we keep the link and derived facts, never the headline.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode, urlsplit

import feedparser

from . import signals as sig
from .base import (
    Candidate,
    Collector,
    FormatMismatch,
    SourceError,
    check_format,
    clean_text,
    extract_cves,
    human_date,
    parse_date,
    safe_url,
)


def describe(victim: str | None, types: list[str], records: int | None, outage: bool) -> str:
    who = victim or "an unnamed organisation"
    if "ransomware" in types and outage:
        return f"a ransomware attack that disrupted services at {who}"
    if "ransomware" in types:
        return f"a ransomware attack on {who}"
    if "wiper" in types:
        return f"a destructive attack on {who}"
    if "supply-chain" in types:
        return f"a supply-chain compromise involving {who}"
    if records:
        return f"a data breach at {who} said to affect about {records:,} people or records"
    if "data-breach" in types:
        return f"a data breach at {who}"
    if outage:
        return f"a cyberattack that disrupted services at {who}"
    return f"a security incident involving {who}"


def title_phrase(types: list[str]) -> str:
    for t, phrase in (
        ("ransomware", "ransomware attack"),
        ("wiper", "destructive attack"),
        ("supply-chain", "supply-chain compromise"),
        ("data-breach", "data breach"),
    ):
        if t in types:
            return phrase
    return "cyberattack"


def read_feed(payload: bytes, fmt: str = "rss"):
    check_format(payload, fmt)
    feed = feedparser.parse(payload, sanitize_html=True, resolve_relative_uris=False)
    if feed.bozo and not feed.entries:
        raise FormatMismatch(f"unparseable feed: {type(feed.bozo_exception).__name__}")
    return feed.entries


def published(entry) -> datetime | None:
    """When the item was published, in UTC. feedparser converts any time zone it was given."""
    t = entry.get("published_parsed") or entry.get("updated_parsed")
    return datetime(*t[:6], tzinfo=UTC) if t else None


def headline_is_incident(headline: str) -> bool:
    return bool(sig.INCIDENT.search(headline))


_LINK = re.compile(r"""href=["'](https?://[^"'<>\s]+)["']""", re.I)
_GOVERNMENT_HOST = re.compile(r"(^|\.)(gov|gob|gouv|govt|go|gc|mil)(\.[a-z]{2})?$")


# government pages about vulnerabilities, linked from most stories and about no organisation
_ADVISORIES = re.compile(r"(^|\.)(cisa\.gov|nist\.gov)$")


# "Example.cx, a forum and marketplace dedicated to unreleased music": breached or not, a site that
# trades in leaked or stolen material is never linked
_TRADES_IN_LEAKS = (
    r"\W+(?:is |was )?(?:an?|the)\s(?:[\w-]+\s){0,6}?(?:forum|marketplace|"
    r"darknet market|(?:leak|piracy|warez|carding|stresser|booter|doxing)\b)"
)


def official_link(entry, victims: list[str], own_url: str) -> str | None:
    """A link in the feed item to the organisation's own site, or to a government one.

    Only a pointer for the editor. It proves nothing until someone has read it.
    """
    html = " ".join([entry.get("summary") or "", *(c.get("value", "") for c in entry.get("content", []))])
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", html))
    victims = [v for v in victims if not re.search(re.escape(v) + _TRADES_IN_LEAKS, text, re.I)]
    names = [n for n in (re.sub(r"[^a-z0-9]", "", v.lower()) for v in victims) if len(n) >= 3]
    for raw in _LINK.findall(html)[:200]:
        url = safe_url(raw)
        host = (urlsplit(url).hostname or "") if url else ""
        if not host or host == urlsplit(own_url).hostname or _ADVISORIES.search(host):
            continue
        label = re.sub(r"[^a-z0-9]", "", host.removeprefix("www."))
        if any(label.startswith(n) for n in names) or (names and _GOVERNMENT_HOST.search(host)):
            return url
    return None


class SourceCollector(Collector):
    def fetch(self, fetcher):
        """The feed, plus older pages while it does not reach back to the last successful run."""
        pages = [fetcher.get(self.config.url).content]
        since = self.last_ok()
        while since and len(pages) < self.config.max_pages:
            try:
                times = [t for t in map(published, read_feed(pages[-1], self.config.format)) if t]
                if not times or min(times) <= since:
                    break
                query = urlencode({self.config.page_param: len(pages) + 1})
                url = f"{self.config.url}{'&' if '?' in self.config.url else '?'}{query}"
                body = fetcher.get(url).content
                read_feed(body, self.config.format)
            except SourceError as exc:  # the first page is still worth having
                self.warnings.append(f"older page {len(pages) + 1} could not be read ({type(exc).__name__})")
                break
            if body in pages:
                break
            pages.append(body)
        return pages

    def parse(self, payload: bytes | list[bytes]) -> list[Candidate]:
        pages = [payload] if isinstance(payload, bytes) else payload
        entries, seen = [], set()
        for page in pages:
            for e in read_feed(page, self.config.format):
                key = e.get("link") or e.get("title")
                if key not in seen:
                    seen.add(key)
                    entries.append(e)
        self.items_seen = len(entries)
        self.oldest_item = min((t for t in map(published, entries) if t), default=None)
        since = self.last_ok()
        if since and self.oldest_item and self.oldest_item > since + timedelta(hours=1):
            hours = (self.oldest_item - since).total_seconds() / 3600
            self.warnings.append(f"the feed starts {hours:.0f} h after the last successful run")
        outlet = self.config.title
        out = []
        for e in entries:
            headline = clean_text(e.get("title"), 200)
            url = safe_url(e.get("link"))
            when = parse_date(e.get("published_parsed") or e.get("updated_parsed") or e.get("published"))
            body = clean_text(e.get("summary") or e.get("description") or "", 4000)
            text = f"{headline}. {body}"
            about = headline_is_incident(headline)
            if not headline or not url or not when:
                missing = "headline" if not headline else "usable link" if not url else "date"
                self.reject(url, when, headline, f"the item has no {missing}", log=about)
                continue
            if not self.in_window(when):
                self.skipped["outside the date window"] += 1
                continue
            cves = extract_cves(text)
            records = sig.records_estimate(text)
            outage = bool(sig.OUTAGE.search(text))
            nation = sig.nation_of(headline)
            types = sig.incident_types(text, nation=nation)
            incident = bool(sig.INCIDENT.search(text))
            if self.config.general_news and not incident:
                self.skipped["not about an incident"] += 1
                continue
            victims = sig.victims_from_headline(headline, body)
            victim = " and ".join(victims) or None
            sectors = sig.sectors_in(text)
            signal = (
                bool(cves)
                or bool(records and records >= 1_000_000)
                or "supply-chain" in types
                or ({"ransomware", "wiper"} & set(types) and outage)
            )
            exploited = bool(sig.EXPLOITED.search(headline))
            if not (signal or victim or exploited):
                self.reject(url, when, headline, sig.NO_NAME if about else "not about an incident", log=about)
                continue
            what = describe(victim, types, records, outage)
            keep_headline = self.config.store_headline
            if victim:
                title = f"{victim} {title_phrase(types)}"
            elif keep_headline:
                title = headline
            else:
                title = f"{outlet} report {url.rstrip('/').rsplit('-', 1)[-1][:40]}"
            out.append(
                Candidate(
                    source=self.config.name,
                    tier=3,
                    kind="news",
                    url=url,
                    source_title=f"{outlet}: {headline}"
                    if keep_headline
                    else f"{outlet} report ({human_date(when)})",
                    title=clean_text(title, 140),
                    date_disclosed=when,
                    summary=f"{outlet} reported on {human_date(when)} {what}. "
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
                    cves=cves[:20],
                    records_affected=records,
                    status="alleged",
                    role="discovery" if (signal or victim) else "corroboration",
                    signals={
                        "outlet": outlet,
                        "records_claimed": records,
                        "outage": outage,
                        "sectors": sectors,
                        "nation_state": nation,
                        "match_text": text,
                        "headline": headline if keep_headline else "",
                        # with a name, a mention in the feed's summary is enough
                        "incident": incident if victim else about,
                        "how": sig.how_it_happened(text),
                        "official_url": official_link(e, victims, url),
                        "origin": sig.origin_of(text, outlet),
                        "disclosed": bool(sig.DISCLOSED.search(text)),
                        "region": self.config.region,
                        "country": sig.country_of(victim or "", headline),
                    },
                    key=f"news:{url}",
                )
            )
        return out
