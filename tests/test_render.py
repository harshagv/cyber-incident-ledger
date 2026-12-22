"""Tests for INCIDENTS.md, incidents.json and feed.xml rendering."""

from __future__ import annotations

import copy
import json
import re
from datetime import UTC, datetime

import defusedxml.ElementTree as SafeET
import pytest
from test_pipeline import base_incident

from pipeline import render, render_feed, render_md

RUN = datetime(2026, 12, 17, 16, 55, 9, tzinfo=UTC)


def incidents(n: int = 3) -> dict[str, dict]:
    out = {}
    for k in range(n):
        inc = base_incident()
        inc["id"] = f"2026-0{k + 1}-example-{k}"
        inc["date_disclosed"] = f"2026-0{k + 1}-10"
        inc["title"] = f"Example {k} breach"
        out[inc["id"]] = inc
    return out


@pytest.mark.parametrize(
    "hostile,forbidden",
    [
        ("[click](javascript:alert(1))", "](javascript"),
        ("<img src=x onerror=alert(1)>", "<img"),
        ("<script>alert(1)</script>", "<script"),
        ("**bold** and `code`", "**bold**"),
        ("see https://evil.example/path", "https://evil"),
        ("# Fake heading", "\n# Fake"),
        ("- fake list item", "\n  - fake"),
    ],
)
def test_fetched_text_cannot_inject_markup(hostile, forbidden):
    inc = base_incident(title=hostile, impact_summary=hostile)
    md = render_md.entry_md(inc)
    # an escaped character (preceded by a backslash) renders as plain text
    unescaped = re.compile(r"(?<!\\)" + re.escape(forbidden[0]) + re.escape(forbidden[1:]))
    assert not unescaped.search(md), md


@pytest.mark.parametrize(
    "url,ok",
    [
        ("https://example.org/a(b)c", True),
        ("http://example.org/x y", True),
        ("javascript:alert(1)", False),
        ("data:text/html,hi", False),
        ("ftp://example.org/", False),
        ("https:///nohost", False),
    ],
)
def test_only_http_links_are_written(url, ok):
    link = render_md.safe_link(url)
    assert (link is not None) == ok
    if link:
        assert "(" not in link and ")" not in link and " " not in link


def test_entry_with_a_bad_link_drops_it_but_keeps_the_others():
    inc = base_incident()
    inc["sources"].append({**inc["sources"][0], "url": "javascript:alert(1)", "name": "bad"})
    md = render_md.entry_md(inc)
    assert "[1](https://regulator.example.gov/notice/1" in md and "javascript" not in md


def test_ledger_order_switch_and_headings():
    incs = incidents()
    asc = render_md.render(incs, [], RUN, order="asc")["INCIDENTS.md"]
    desc = render_md.render(incs, [], RUN, order="desc")["INCIDENTS.md"]
    assert asc.index("### January 2026") < asc.index("### March 2026")
    assert desc.index("### March 2026") < desc.index("### January 2026")
    assert "[January](#january-2026)" in asc
    with pytest.raises(ValueError):
        render_md.render(incs, [], RUN, order="sideways")


def test_header_shows_utc_and_sydney_time_and_counts():
    md = render_md.render(incidents(), [], RUN)["INCIDENTS.md"]
    assert "2026-12-17 16:55 UTC (2026-12-18 03:55 AEDT)" in md
    assert "**3 incidents**" in md and "docs/INCLUSION_CRITERIA.md" in md


def test_latest_additions_lists_the_last_runs_entries():
    incs = incidents()
    md = render_md.render(incs, ["2026-02-example-1"], RUN)["INCIDENTS.md"]
    latest = md.split("## Latest additions")[1].split("## Contents")[0]
    assert "Example 1 breach" in latest and "Example 0 breach" not in latest


def test_year_and_month_precision_dates():
    inc = base_incident(date_disclosed="2008-01-01", date_precision="year")
    assert render_md.display_date(inc) == "2008"
    assert render_md.group_key(inc) == ("2008", "2008, month not known")
    assert render_md.anchor("2008, month not known") == "2008-month-not-known"


def test_split_into_year_files_past_the_size_limit(tmp_path):
    files = render_md.render(incidents(), [], RUN, split_bytes=500)
    assert set(files) == {"INCIDENTS.md", "ledger/2026.md"}
    assert "(ledger/2026.md)" in files["INCIDENTS.md"]
    assert "Example 2 breach" in files["ledger/2026.md"]
    render_md.write(tmp_path, files)
    assert (tmp_path / "ledger" / "2026.md").exists()
    # back under the limit: the year files are removed
    render_md.write(tmp_path, render_md.render(incidents(), [], RUN))
    assert not (tmp_path / "ledger").exists()


def test_feed_is_valid_atom_with_escaped_text():
    incs = incidents()
    first = next(iter(incs.values()))
    first["title"] = "<b>Tags</b> & ampersands"
    xml = render_feed.render(incs, RUN, "https://ledger.example")
    root = SafeET.fromstring(xml.encode())
    ns = {"a": "http://www.w3.org/2005/Atom"}
    entries = root.findall("a:entry", ns)
    assert len(entries) == 3
    titles = [e.find("a:title", ns).text for e in entries]
    assert "<b>Tags</b> & ampersands" in titles  # parsed back as text, never markup
    assert entries[0].find("a:link[@rel='alternate']", ns).get("href").startswith("https://ledger.example/")


def test_render_main_is_idempotent(tmp_path):
    (tmp_path / "data" / "incidents" / "2026").mkdir(parents=True)
    from pipeline import store

    for inc in incidents().values():
        store.write(copy.deepcopy(inc), tmp_path / "data" / "incidents")
    (tmp_path / "data" / ".last_run").write_text("2026-12-17T16:55:09Z\n")
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "ledger.yaml").write_text(
        "site_url: https://ledger.example\nrepo_url: https://github.com/x/y\n"
        "incidents_md: {sort: asc, split_bytes: 1000000, latest_limit: 50}\nfeed: {limit: 50}\n"
    )
    assert render.main(["--root", str(tmp_path)]) == 0
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert render.main(["--root", str(tmp_path)]) == 0
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    data = json.loads((tmp_path / "data" / "incidents.json").read_text())
    assert data["count"] == 3 and data["license"].startswith("CC BY 4.0")


# an entry line starts with its date at the entry's precision: 2026-11-10, 2026-11 or 2026
LEDGER_DATE = r"^- \*\*(\d{4}(?:-\d{2}){0,2})\*\*"


def _rendered_root(tmp_path):
    from pipeline import store

    (tmp_path / "data" / "incidents").mkdir(parents=True)
    for inc in incidents().values():
        store.write(copy.deepcopy(inc), tmp_path / "data" / "incidents")
    (tmp_path / "data" / ".last_run").write_text("2026-12-17T16:55:09Z\n")
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "ledger.yaml").write_text(
        "site_url: https://ledger.example\nrepo_url: https://github.com/x/y\n"
        "incidents_md: {sort: asc, split_bytes: 1000000, latest_limit: 50}\nfeed: {limit: 50}\n"
    )
    assert render.main(["--root", str(tmp_path)]) == 0
    return tmp_path


def test_check_passes_when_generated_files_match(tmp_path):
    root = _rendered_root(tmp_path)
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert render.main(["--root", str(root), "--check"]) == 0
    assert before == {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}


@pytest.mark.parametrize("target", ["INCIDENTS.md", "feed.xml", "data/incidents.json"])
def test_check_fails_on_hand_edits_and_writes_nothing(tmp_path, target):
    root = _rendered_root(tmp_path)
    path = root / target
    path.write_text(path.read_text() + "hand edit\n")
    edited = path.read_bytes()
    assert render.main(["--root", str(root), "--check"]) == 1
    assert path.read_bytes() == edited


def test_check_fails_when_an_entry_changes(tmp_path):
    from pipeline import store

    root = _rendered_root(tmp_path)
    path = next((root / "data" / "incidents").rglob("*.yaml"))
    inc = store.load_file(path)
    inc["impact_summary"] = "A corrected summary written for this test."
    store.write(inc, root / "data" / "incidents")
    assert render.main(["--root", str(root), "--check"]) == 1


def test_ledger_is_in_chronological_order(tmp_path):
    root = _rendered_root(tmp_path)
    dates = re.findall(LEDGER_DATE, (root / "INCIDENTS.md").read_text(), flags=re.M)
    assert dates and dates == sorted(dates)
    data = json.loads((root / "data" / "incidents.json").read_text())
    keys = [(i["date_disclosed"], i["id"]) for i in data["incidents"]]
    assert keys == sorted(keys)
