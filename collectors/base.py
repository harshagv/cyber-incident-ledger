"""Shared plumbing for every collector: config, safe HTTP, format checks, text hygiene.

Everything fetched from the network is untrusted. This module enforces the rules
from the README's security section:

* a descriptive User-Agent, a request timeout and a hard response-size cap;
* bounded retries with exponential backoff, and a per-source rate limit;
* strict parsing (JSON via the stdlib, XML via defusedxml / feedparser);
* text is reduced to plain text (no markup) before it reaches the pipeline;
* only http(s) URLs survive.

Collectors subclass :class:`Collector`. Most only implement ``parse``; the base
class fetches ``config.url`` and checks the format first.
"""

from __future__ import annotations

import html
import json
import logging
import re
import threading
import time
import unicodedata
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from defusedxml import ElementTree as SafeET

log = logging.getLogger("collectors")

DEFAULT_UA = "cyber-incident-ledger/0.1 (+https://github.com/harshagv/cyber-incident-ledger)"


class SourceError(Exception):
    """A source could not be fetched or did not look like we expect."""


class FormatMismatch(SourceError):
    """The response parsed, but not in the format the registry says it should be."""


class SkipSource(SourceError):
    """The source chose not to run (for example a required key is missing)."""


# --------------------------------------------------------------------------- config


@dataclass(frozen=True)
class SourceConfig:
    name: str
    title: str
    tier: int
    url: str
    type: str
    format: str
    parser: str
    role: str
    rate_limit: dict
    needs_key: bool
    enabled: bool
    terms_url: str
    kind: str | None = None
    key_env: str | None = None
    criteria: tuple[str, ...] = ()
    extra_urls: tuple[str, ...] = ()
    max_response_bytes: int = 20_000_000
    timeout_seconds: float = 30
    retries: int = 3
    backoff_base_seconds: float = 2
    user_agent: str = DEFAULT_UA
    disabled_reason: str | None = None
    by_hand: str | None = None  # why scheduled runs leave it alone; read when named with --only
    general_news: bool = False  # covers more than security: keep only items about an incident
    store_headline: bool = True  # False: keep the link and derived facts, never the headline
    region: str | None = None  # country whose official disclosures we cannot read automatically
    max_pages: int = 1  # older feed pages to read when the first does not reach the last run
    page_param: str = "paged"  # query parameter that selects an older page
    raw: dict = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_registry(cls, entry: dict, defaults: dict) -> SourceConfig:
        merged = {**defaults, **entry}
        return cls(
            name=merged["name"],
            title=merged["title"],
            tier=int(merged["tier"]),
            url=merged["url"],
            type=merged["type"],
            format=merged["format"],
            parser=merged["parser"],
            role=merged["role"],
            rate_limit=merged.get("rate_limit") or {"requests": 1, "per_seconds": 1},
            needs_key=bool(merged.get("needs_key", False)),
            enabled=bool(merged.get("enabled", True)),
            terms_url=str(merged.get("terms_url", "")).split("#")[0].strip(),
            kind=merged.get("kind"),
            key_env=merged.get("key_env"),
            criteria=tuple(merged.get("criteria") or ()),
            extra_urls=tuple(merged.get("extra_urls") or ()),
            max_response_bytes=int(merged.get("max_response_bytes", 20_000_000)),
            timeout_seconds=float(merged.get("timeout_seconds", 30)),
            retries=int(merged.get("retries", 3)),
            backoff_base_seconds=float(merged.get("backoff_base_seconds", 2)),
            user_agent=merged.get("user_agent", DEFAULT_UA),
            disabled_reason=merged.get("disabled_reason"),
            by_hand=merged.get("by_hand"),
            general_news=bool(merged.get("general_news", False)),
            store_headline=bool(merged.get("store_headline", True)),
            region=merged.get("region"),
            max_pages=int(merged.get("max_pages", 1)),
            page_param=str(merged.get("page_param", "paged")),
            raw=entry,
        )


# --------------------------------------------------------------------------- candidates


@dataclass
class Candidate:
    """One possible incident, as a collector understood it. Not yet normalised.

    ``signals`` carry evidence that cannot be read back from the stored entry
    (for example "this advisory describes an active campaign"); the criteria
    module checks them against the source kind before accepting a criterion.
    """

    source: str
    tier: int
    kind: str
    url: str
    title: str
    date_disclosed: date
    summary: str
    source_title: str | None = None
    date_occurred: str | None = None
    date_precision: str = "day"
    victims: list[dict] = field(default_factory=list)
    affected_products: list[dict] = field(default_factory=list)
    incident_types: list[str] = field(default_factory=list)
    threat_actors: list[dict] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    cve_metrics: dict[str, dict] = field(default_factory=dict)
    mitre_attack: list[str] = field(default_factory=list)
    records_affected: int | None = None
    status: str = "confirmed"
    criteria: set[str] = field(default_factory=set)
    signals: dict[str, Any] = field(default_factory=dict)
    role: str = "primary"
    extra_sources: list[dict] = field(default_factory=list)
    match_window_days: int = 7
    malicious: bool = True
    key: str | None = None  # stable per-source identifier (CVE id, adsh, breach name ...)
    article: str = ""  # untrusted source text, only for the optional LLM summary; never stored


@dataclass
class CollectorResult:
    source: str
    tier: int
    status: str  # ok | failed | skipped | disabled | by-hand
    candidates: list[Candidate] = field(default_factory=list)
    enrichment: Any = None
    error: str | None = None
    duration_seconds: float = 0.0
    bytes_fetched: int = 0
    items_seen: int = 0
    requests: int = 0
    retries: int = 0
    oldest_item: datetime | None = None  # publication time of the oldest item the source still offered
    rejected: list[dict] = field(default_factory=list)  # reports not taken further, with the reason
    skipped: Counter = field(default_factory=Counter)  # items that were never candidates, by reason
    warnings: list[str] = field(default_factory=list)  # the source worked, but not completely

    def health(self) -> dict:
        return {
            "source": self.source,
            "tier": self.tier,
            "status": self.status,
            "error": self.error,
            "candidates": len(self.candidates),
            "items_seen": self.items_seen,
            "bytes_fetched": self.bytes_fetched,
            "duration_seconds": round(self.duration_seconds, 2),
            "requests": self.requests,
            "retries": self.retries,
            "warnings": self.warnings,
        }


# --------------------------------------------------------------------------- http


class RateLimiter:
    """Simple sliding-window limiter: at most ``requests`` per ``per_seconds``."""

    def __init__(self, requests: int, per_seconds: float):
        self.requests = max(1, int(requests))
        self.per = float(per_seconds)
        self._stamps: list[float] = []
        self._lock = threading.Lock()

    def wait(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                self._stamps = [t for t in self._stamps if now - t < self.per]
                if len(self._stamps) < self.requests:
                    self._stamps.append(now)
                    return
                sleep_for = self.per - (now - self._stamps[0]) + 0.01
            time.sleep(sleep_for)


RETRY_STATUS = {429, 500, 502, 503, 504}


class Fetcher:
    """httpx wrapper with size caps, retries, backoff and rate limiting."""

    def __init__(self, config: SourceConfig, extra_headers: dict | None = None, sleep=time.sleep):
        self.config = config
        self.limiter = RateLimiter(
            config.rate_limit.get("requests", 1), config.rate_limit.get("per_seconds", 1)
        )
        headers = {"User-Agent": config.user_agent, "Accept-Encoding": "gzip"}
        headers.update(extra_headers or {})
        self.client = httpx.Client(
            headers=headers,
            timeout=httpx.Timeout(config.timeout_seconds, connect=15),
            follow_redirects=True,
            max_redirects=5,
        )
        self.bytes_fetched = 0
        self.requests = 0
        self.retries = 0
        self._sleep = sleep

    def close(self) -> None:
        self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def request(self, method: str, url: str, *, max_bytes: int | None = None, **kwargs) -> httpx.Response:
        if not is_http_url(url):
            raise SourceError(f"refusing non-http(s) URL: {url!r}")
        cap = max_bytes or self.config.max_response_bytes
        last_exc: Exception | None = None
        for attempt in range(self.config.retries + 1):
            self.limiter.wait()
            self.requests += 1
            self.retries += attempt > 0
            try:
                with self.client.stream(method, url, **kwargs) as resp:
                    if resp.status_code in RETRY_STATUS and attempt < self.config.retries:
                        delay = _retry_after(resp) or self.config.backoff_base_seconds * 2**attempt
                        log.info("%s: HTTP %s, retrying in %.1fs", self.config.name, resp.status_code, delay)
                        self._sleep(min(delay, 60))
                        continue
                    declared = resp.headers.get("content-length")
                    if declared and declared.isdigit() and int(declared) > cap:
                        raise SourceError(f"response too large: {declared} > {cap} bytes")
                    body = bytearray()
                    for chunk in resp.iter_bytes():
                        body.extend(chunk)
                        if len(body) > cap:
                            raise SourceError(f"response exceeded {cap} bytes")
                    self.bytes_fetched += len(body)
                    # iter_bytes() already decoded gzip/deflate; drop the header so the
                    # rebuilt response is not decoded a second time.
                    headers = [
                        (k, v)
                        for k, v in resp.headers.multi_items()
                        if k.lower() not in {"content-encoding", "content-length"}
                    ]
                    out = httpx.Response(
                        resp.status_code, headers=headers, content=bytes(body), request=resp.request
                    )
                    if out.status_code >= 400:
                        raise SourceError(f"HTTP {out.status_code} from {_host(url)}")
                    return out
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                if attempt < self.config.retries:
                    self._sleep(self.config.backoff_base_seconds * 2**attempt)
                    continue
        raise SourceError(f"{type(last_exc).__name__} talking to {_host(url)}") from last_exc

    def get(self, url: str, **kw) -> httpx.Response:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> httpx.Response:
        return self.request("POST", url, **kw)


def _retry_after(resp: httpx.Response) -> float | None:
    value = resp.headers.get("retry-after", "")
    return float(value) if value.isdigit() else None


def _host(url: str) -> str:
    return urlsplit(url).netloc


# --------------------------------------------------------------------------- format checks


def load_json(payload: bytes) -> Any:
    try:
        return json.loads(payload)
    except (ValueError, UnicodeDecodeError) as exc:
        raise FormatMismatch(f"expected JSON: {exc}") from exc


def check_format(payload: bytes, fmt: str) -> None:
    """Raise FormatMismatch unless ``payload`` looks like ``fmt``."""
    head = payload[:2048].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if fmt in {"json", "stix"}:
        if not head.startswith((b"{", b"[")):
            raise FormatMismatch(f"expected {fmt}, got {head[:40]!r}")
        return
    if fmt in {"rss", "rdf", "atom", "sitemap", "xml"}:
        if not head.startswith(b"<"):
            raise FormatMismatch(f"expected XML ({fmt}), got {head[:40]!r}")
        try:
            root = SafeET.fromstring(payload)
        except Exception as exc:  # defusedxml raises several types
            raise FormatMismatch(f"invalid or unsafe XML: {type(exc).__name__}") from exc
        tag = root.tag.rsplit("}", 1)[-1].lower()
        expected = {
            "rss": {"rss", "rdf"},
            "rdf": {"rdf"},
            "atom": {"feed"},
            "sitemap": {"urlset", "sitemapindex"},
            "xml": {tag},
        }[fmt]
        if tag not in expected:
            raise FormatMismatch(f"expected {fmt} root, got <{tag}>")
        return
    if fmt == "html":
        if b"<html" not in payload[:4096].lower() and b"<!doctype" not in head:
            raise FormatMismatch("expected HTML")
        return
    if fmt == "csv":
        if head.startswith(b"<"):
            raise FormatMismatch("expected CSV, got markup")
        return
    raise FormatMismatch(f"unknown format {fmt!r}")


# --------------------------------------------------------------------------- text hygiene

_TAG = re.compile(r"<[^>]*>")
_WS = re.compile(r"\s+")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)


def clean_text(value: Any, max_len: int | None = None) -> str:
    """Plain text only: strip tags, unescape entities, drop control chars and <>."""
    if value is None:
        return ""
    text = html.unescape(_TAG.sub(" ", str(value)))
    text = unicodedata.normalize("NFKC", text)
    text = _CTRL.sub(" ", text).replace("<", " ").replace(">", " ")
    text = _WS.sub(" ", text).strip()
    if max_len and len(text) > max_len:
        cut = text[: max_len - 1].rsplit(" ", 1)[0].rstrip(",;:-")
        text = cut + "…"
    return text


def is_http_url(url: Any) -> bool:
    if not isinstance(url, str) or len(url) > 2048:
        return False
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return False
    return not re.search(r"[\s<>\"']", url)


# Never link to leak sites, forums that trade in stolen or leaked material, paste sites or onion services.
BLOCKED_HOST_PATTERNS = (
    re.compile(r"\.onion$"),
    re.compile(r"(^|\.)(pastebin\.com|ghostbin\.\w+|paste\.ee|rentry\.co|controlc\.com)$"),
    re.compile(r"(^|\.)(breachforums?\.\w+|raidforums\.com|exploit\.in|xss\.is)$"),
    re.compile(r"(^|\.)(leak(s|ed|base|zone)?\.\w+|(cracked|nulled)\.(io|to|sh|ax))$"),
    re.compile(r"(^|\.)(t\.me|telegram\.me|mega\.nz|anonfiles\.com|gofile\.io)$"),
)


def safe_url(url: Any) -> str | None:
    """Return a cleaned http(s) URL, or None if unsafe or blocked."""
    if not is_http_url(url):
        return None
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    if any(p.search(host) for p in BLOCKED_HOST_PATTERNS):
        return None
    # drop tracking parameters; keep the rest of the query
    query = "&".join(
        kv
        for kv in parts.query.split("&")
        if kv and not kv.lower().startswith(("utm_", "fbclid", "gclid", "mc_cid", "mc_eid"))
    )
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def extract_cves(*texts: str) -> list[str]:
    found: list[str] = []
    for text in texts:
        for year, num in CVE_RE.findall(text or ""):
            cve = f"CVE-{year}-{num}"
            if cve not in found:
                found.append(cve)
    return found


def parse_date(value: Any) -> date | None:
    """Parse the date formats our sources use. Returns None if unparseable."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.astimezone(UTC).date() if value.tzinfo else value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, time.struct_time):
        return date(value.tm_year, value.tm_mon, value.tm_mday)
    text = str(value).strip()
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z"):
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            pass
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        pass
    from dateutil import parser as dparser

    try:
        return dparser.parse(text, fuzzy=False).date()
    except (ValueError, OverflowError):
        return None


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def word_cap(text: str, limit: int = 50) -> str:
    words = text.split()
    if len(words) <= limit:
        return text
    return " ".join(words[:limit]).rstrip(",;:") + "…"


# --------------------------------------------------------------------------- collector


class Collector:
    """Base class. Subclasses implement ``parse`` and may override ``fetch``."""

    #: set by subclasses that enrich rather than create entries
    enrichment = False

    def __init__(
        self, config: SourceConfig, *, since: date, now: datetime | None = None, env: dict | None = None
    ):
        self.config = config
        self.since = since
        self.now = now or utcnow()
        self.env = env or {}
        self.context: dict = {}
        self.oldest_item: datetime | None = None
        self.rejected: list[dict] = []
        self.skipped: Counter = Counter()
        self.warnings: list[str] = []

    # -- fetch -------------------------------------------------------------
    def fetcher(self, **headers) -> Fetcher:
        return Fetcher(self.config, extra_headers=headers)

    def fetch(self, fetcher: Fetcher) -> Any:
        """Default: GET the main URL (and extra_urls), check format, return payload(s)."""
        payloads = []
        for url in (self.config.url, *self.config.extra_urls):
            body = fetcher.get(url).content
            check_format(body, self.config.format)
            payloads.append(body)
        return payloads[0] if len(payloads) == 1 else payloads

    def read_saved(self, paths: list[Path]) -> Any:
        """The same payload as fetch(), from copies that a person saved from a browser."""
        payloads = []
        for path in paths:
            if path.stat().st_size > self.config.max_response_bytes:
                raise SourceError(f"{path.name} is larger than {self.config.max_response_bytes} bytes")
            body = path.read_bytes()
            check_format(body, self.config.format)
            payloads.append(body)
        return payloads[0] if len(payloads) == 1 else payloads

    # -- parse -------------------------------------------------------------
    def parse(self, payload: Any) -> list[Candidate] | Any:
        raise NotImplementedError

    # -- run ---------------------------------------------------------------
    def collect(self, context: dict | None = None) -> CollectorResult:
        self.context = context or {}
        started = time.monotonic()
        result = CollectorResult(source=self.config.name, tier=self.config.tier, status="ok")
        if not self.config.enabled:
            result.status = "disabled"
            result.error = self.config.disabled_reason
            return result
        if self.config.by_hand and self.config.name not in (self.context.get("named") or ()):
            result.status, result.error = "by-hand", self.config.by_hand
            return result
        try:
            if self.context.get("saved"):
                payload = self.read_saved(self.context["saved"])
            else:
                with self.fetcher(**self.extra_headers()) as fetcher:
                    try:
                        payload = self.fetch(fetcher)
                    finally:  # a source that fails still reports what it tried
                        result.bytes_fetched = fetcher.bytes_fetched
                        result.requests, result.retries = fetcher.requests, fetcher.retries
            parsed = self.parse(payload)
            if self.enrichment:
                result.enrichment = parsed
                result.items_seen = len(parsed) if hasattr(parsed, "__len__") else 0
            else:
                result.candidates = list(parsed)
                result.items_seen = getattr(self, "items_seen", len(result.candidates))
        except SkipSource as exc:
            result.status, result.error = "skipped", str(exc)
        except Exception as exc:  # one source failing must not stop the run
            log.warning("%s failed: %s", self.config.name, exc)
            result.status, result.error = "failed", f"{type(exc).__name__}: {exc}"[:300]
        result.oldest_item, result.rejected = self.oldest_item, self.rejected
        result.skipped, result.warnings = self.skipped, self.warnings
        result.duration_seconds = time.monotonic() - started
        return result

    def reject(self, url, when, headline: str, reason: str, *, log: bool, outlet: str = "") -> None:
        """Note an item that goes no further. `log` keeps the item itself, not only a count.

        The headline stays in memory for later checks. pipeline/rejections.py decides whether it
        may be written.
        """
        self.skipped[reason] += 1
        if log and url:
            self.rejected.append(
                {
                    "source": self.config.name,
                    "outlet": outlet or self.config.title,
                    "url": url,
                    "date": when.isoformat() if when else None,
                    "headline": headline,
                    "may_store_headline": self.config.store_headline,
                    "stage": "extraction",
                    "reason": reason,
                }
            )

    def last_ok(self) -> datetime | None:
        """When this source last worked, so a collector can read everything published since."""
        return (self.context.get("last_ok") or {}).get(self.config.name)

    def extra_headers(self) -> dict:
        return {}

    # -- helpers -----------------------------------------------------------
    def in_window(self, d: date | None) -> bool:
        return d is not None and d >= self.since and d <= self.now.date()

    def source_kind(self, default: str) -> str:
        return self.config.kind or default


def chunked(items: Iterable, size: int):
    batch: list = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


def human_date(d: date) -> str:
    """'6 October 2026' on every platform (strftime %-d is not portable)."""
    return f"{d.day} {d:%B %Y}"
