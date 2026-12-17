"""Safety tests for the shared HTTP and text-handling layer."""

from __future__ import annotations

import dataclasses

import httpx
import pytest
import respx
from conftest import CONFIGS

from collectors.base import (
    Fetcher,
    FormatMismatch,
    SourceError,
    check_format,
    clean_text,
    safe_url,
    word_cap,
)

# the real KEV limit is 1 request a minute; tests use a fast copy of the config
CFG = dataclasses.replace(CONFIGS["cisa_kev"], rate_limit={"requests": 100, "per_seconds": 1})
URL = CFG.url


def fetcher(**kw):
    return Fetcher(CFG, sleep=lambda s: None, **kw)


@respx.mock
def test_sends_descriptive_user_agent():
    route = respx.get(URL).mock(return_value=httpx.Response(200, json={"ok": 1}))
    fetcher().get(URL)
    assert "cyber-incident-ledger" in route.calls[0].request.headers["user-agent"]


@respx.mock
def test_retries_then_succeeds():
    route = respx.get(URL).mock(side_effect=[httpx.Response(503), httpx.Response(200, text="{}")])
    assert fetcher().get(URL).status_code == 200
    assert route.call_count == 2


@respx.mock
def test_gives_up_after_retries():
    respx.get(URL).mock(return_value=httpx.Response(503))
    with pytest.raises(SourceError, match="HTTP 503"):
        fetcher().get(URL)


@respx.mock
def test_timeout_becomes_source_error():
    respx.get(URL).mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(SourceError, match="ReadTimeout"):
        fetcher().get(URL)


@respx.mock
def test_size_cap_enforced_while_streaming():
    chunks = (b"x" * 1000 for _ in range(5))  # no content-length header
    respx.get(URL).mock(return_value=httpx.Response(200, content=chunks))
    with pytest.raises(SourceError, match="exceeded"):
        fetcher().get(URL, max_bytes=1000)


@respx.mock
def test_declared_size_cap():
    respx.get(URL).mock(
        return_value=httpx.Response(200, content=b"{}", headers={"content-length": "999999999"})
    )
    with pytest.raises(SourceError, match="too large"):
        fetcher().get(URL)


def test_refuses_non_http_urls():
    with pytest.raises(SourceError):
        fetcher().get("file:///etc/passwd")


def test_xml_bomb_rejected():
    bomb = b"""<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>
    <rss><channel><title>&lol2;</title></channel></rss>"""
    with pytest.raises(FormatMismatch, match="unsafe"):
        check_format(bomb, "rss")


@pytest.mark.parametrize(
    ("payload", "fmt"),
    [(b"<html></html>", "json"), (b'{"a":1}', "rss"), (b"<feed/>", "rss"), (b"plain", "html")],
)
def test_format_mismatch(payload, fmt):
    with pytest.raises(FormatMismatch):
        check_format(payload, fmt)


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://www.cisa.gov/x?utm_source=rss&id=1", "https://www.cisa.gov/x?id=1"),
        ("javascript:alert(1)", None),
        ("http://abcdefghij.onion/leak", None),
        ("https://pastebin.com/abc", None),
        ("https://t.me/leakchannel", None),
        ("https://example.org/a b", None),
        ("ftp://example.org/", None),
    ],
)
def test_safe_url(url, ok):
    assert safe_url(url) == ok


def test_clean_text_strips_markup_and_controls():
    assert clean_text("<script>x</script> A&amp;B\x00 <b>C</b>") == "x A&B C"
    assert "<" not in clean_text("a < b > c")
    assert clean_text("word " * 100, max_len=20).endswith("…")


def test_word_cap():
    assert len(word_cap("w " * 80).split()) == 50


def test_rate_limiter_spaces_requests():
    import time

    from collectors.base import RateLimiter

    lim = RateLimiter(2, 0.3)
    start = time.monotonic()
    for _ in range(3):
        lim.wait()
    assert time.monotonic() - start >= 0.28
