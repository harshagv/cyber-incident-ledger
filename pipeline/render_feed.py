"""Render feed.xml, an Atom feed of the newest additions to the ledger."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime

ATOM = "http://www.w3.org/2005/Atom"
ET.register_namespace("", ATOM)


def _el(parent, tag: str, text: str | None = None, **attrs) -> ET.Element:
    e = ET.SubElement(parent, f"{{{ATOM}}}{tag}", attrs)
    if text is not None:
        e.text = text  # ElementTree escapes text and attribute values
    return e


def _iso(ts: str | datetime) -> str:
    return ts if isinstance(ts, str) else ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def tag_uri(site_url: str, entry_id: str) -> str:
    host = site_url.split("://", 1)[-1].rstrip("/")
    return f"tag:{host},2026:incident/{entry_id}"


def render(incidents: dict[str, dict], last_run: datetime, site_url: str, limit: int = 50) -> str:
    site = site_url.rstrip("/")
    newest = sorted(
        incidents.values(), key=lambda i: (i["first_seen"], i["date_disclosed"], i["id"]), reverse=True
    )[:limit]
    feed = ET.Element(f"{{{ATOM}}}feed")
    _el(feed, "id", f"{site}/feed.xml")
    _el(feed, "title", "Cyber Incident Ledger: new additions")
    _el(feed, "subtitle", "Major cybersecurity incidents, each with sources. Data licensed CC BY 4.0.")
    _el(feed, "updated", _iso(last_run))
    _el(feed, "link", rel="self", href=f"{site}/feed.xml", type="application/atom+xml")
    _el(feed, "link", rel="alternate", href=f"{site}/", type="text/html")
    _el(feed, "rights", "Dataset CC BY 4.0. Linked sources keep their own rights.")
    author = _el(feed, "author")
    _el(author, "name", "Cyber Incident Ledger")
    for inc in newest:
        entry = _el(feed, "entry")
        _el(entry, "id", tag_uri(site, inc["id"]))
        _el(entry, "title", inc["title"], type="text")
        _el(entry, "published", inc["first_seen"])
        _el(entry, "updated", inc["last_updated"])
        _el(entry, "link", rel="alternate", href=f"{site}/incidents/{inc['id']}/", type="text/html")
        for src in inc["sources"][:5]:
            if src["url"].startswith(("https://", "http://")):
                _el(entry, "link", rel="related", href=src["url"], title=src["name"])
        for t in inc["incident_types"]:
            _el(entry, "category", term=t)
        _el(entry, "category", term=f"severity:{inc['severity']}")
        _el(
            entry,
            "summary",
            f"{inc['date_disclosed']} · {inc['severity']} · {inc['status']}. {inc['impact_summary']}",
            type="text",
        )
    ET.indent(feed)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(feed, encoding="unicode") + "\n"
