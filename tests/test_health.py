"""Failure counts per source, and the alert that reports official sources that keep failing."""

import json
from datetime import timedelta

import pytest
from conftest import FIX, NOW, ROOT, make

from collectors.base import CollectorResult
from collectors.runner import RunOutput
from pipeline import health_alert, metrics, run


def result(name, status, tier=1, error=None):
    out = RunOutput()
    out.results[name] = CollectorResult(name, tier, status, error=error)
    return out


def test_failures_add_up_and_a_success_resets_them():
    h = None
    for expected in (1, 2, 3):
        h = run.health(result("acsc", "failed"), NOW, h)
        assert h["sources"][0]["consecutive_failures"] == expected and h["sources"][0]["last_ok"] is None
    h = run.health(result("acsc", "ok"), NOW, h)
    assert h["sources"][0]["consecutive_failures"] == 0 and h["sources"][0]["last_ok"]
    h = run.health(result("acsc", "skipped"), NOW, h)
    assert h["sources"][0]["consecutive_failures"] == 1 and h["sources"][0]["last_ok"]


def test_a_partial_run_keeps_the_other_sources():
    h = run.health(result("acsc", "failed"), NOW)
    assert {r["source"] for r in run.health(result("hibp", "ok", 2), NOW, h, partial=True)["sources"]} == {
        "acsc",
        "hibp",
    }
    assert [r["source"] for r in run.health(result("hibp", "ok", 2), NOW, h)["sources"]] == ["hibp"]


def row(name, tier, status, n, error="boom"):
    return {
        "source": name,
        "tier": tier,
        "status": status,
        "consecutive_failures": n,
        "last_ok": None,
        "error": error,
    }


def test_sources_failing_three_times_are_reported_official_ones_first():
    rows = [
        row("acsc", 1, "failed", 4),
        row("sec_edgar", 2, "skipped", 3),
        row("cert_eu", 1, "failed", 2),
        row("itnews", 3, "failed", 9),
        row("hibp", 2, "ok", 0),
        {"source": "off", "tier": 1, "status": "disabled"},
    ]
    assert [r["source"] for r in health_alert.failing({"sources": rows})] == [
        "acsc",
        "sec_edgar",
        "itnews",
    ]


def test_alert_writes_the_issue_and_the_count(tmp_path, monkeypatch):
    nasty = "x | `y` @someone\n# heading [a](http://b)"
    health = {"sources": [row("acsc", 1, "failed", 3, nasty)]}
    (tmp_path / "source_health.json").write_text(json.dumps(health))
    out, body = tmp_path / "out", tmp_path / "body.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    assert health_alert.main(["--data", str(tmp_path), "--body", str(body)]) == 0
    assert out.read_text() == "failing=1\n"
    line = next(x for x in body.read_text().splitlines() if x.startswith("| `acsc`"))
    assert line.count("|") == 6 and "`x y @someone # heading [a](http://b)`" in line


# --------------------------------------------------------------------------- read by hand


def test_a_scheduled_run_does_not_contact_a_site_that_refuses_it(monkeypatch):
    c = make("acsc")
    monkeypatch.setattr(c, "fetch", lambda fetcher: pytest.fail("contacted"))
    res = c.collect({"named": None})
    assert res.status == "by-hand" and "browser" in res.error and res.requests == 0


def test_saved_pages_are_read_like_the_site(tmp_path, monkeypatch):
    c = make("acsc")
    monkeypatch.setattr(c, "fetch", lambda fetcher: pytest.fail("contacted"))
    files = [FIX / "acsc" / f"feed{n}.xml" for n in (0, 1)]
    res = c.collect({"named": {"acsc"}, "saved": files})
    assert (res.status, res.items_seen, len(res.candidates)) == ("ok", 13, 3)
    page = tmp_path / "wrong.xml"
    page.write_text("<html><body>Access denied</body></html>")
    assert make("acsc").collect({"named": {"acsc"}, "saved": [page]}).status == "failed"
    page.write_bytes(b"<" * (c.config.max_response_bytes + 1))
    assert "larger than" in make("acsc").collect({"named": {"acsc"}, "saved": [page]}).error


@pytest.mark.parametrize("only", [[], ["--only", "acsc,hibp"]])
def test_saved_pages_need_one_named_source(only, tmp_path):
    with pytest.raises(SystemExit):
        run.main(["--data", str(tmp_path), "--saved", "x.xml", *only])


def test_reading_one_source_by_hand_keeps_the_daily_run_on_time(tmp_path, monkeypatch):
    asked = {}

    def collect(**kw):
        asked.update(kw)
        return result("acsc", "ok")

    monkeypatch.setattr(run, "run_collectors", collect)
    (tmp_path / ".last_run").write_text("2026-12-16T12:00:00Z\n")
    assert run.main(["--data", str(tmp_path), "--only", "acsc", "--saved", "a.xml"]) == 0
    assert asked["context"]["named"] == asked["only"] == {"acsc"}
    assert (tmp_path / ".last_run").read_text() == "2026-12-16T12:00:00Z\n"


def test_a_source_read_by_hand_is_neither_failing_nor_forgotten():
    h = run.health(result("acsc", "ok"), NOW)
    for days, due in ((1, []), (14, []), (15, ["acsc"])):
        h = run.health(result("acsc", "by-hand", error="refused"), NOW + timedelta(days=days), h)
        assert health_alert.failing(h) == []
        assert [r["source"] for r in health_alert.due_by_hand(h)] == due
    never = run.health(result("acsc", "by-hand"), NOW)
    assert [r["source"] for r in health_alert.due_by_hand(never)] == ["acsc"]


def test_the_issue_says_what_to_read_by_hand(tmp_path, monkeypatch):
    out, body = tmp_path / "out", tmp_path / "body.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    health = run.health(result("acsc", "by-hand"), NOW)
    (tmp_path / "source_health.json").write_text(json.dumps(health))
    assert health_alert.main(["--data", str(tmp_path), "--body", str(body)]) == 0
    text = body.read_text()
    assert out.read_text() == "failing=1\n" and "| `acsc` | never |" in text
    assert "#sources-read-by-hand" in text and "failed in several runs" not in text
    assert "## Sources read by hand" in (ROOT / "docs/SOURCES.md").read_text()


def test_only_sources_that_scheduled_runs_can_reach_count_as_missing():
    seen = result("hibp", "ok", 2)
    seen.results["acsc"] = CollectorResult("acsc", 1, "by-hand")
    m = metrics.build(
        seen,
        now=NOW,
        duration=1,
        previous_run=None,
        history=None,
        created=0,
        updated=0,
        attached=0,
        duplicates=0,
        leads_listed=0,
        new_leads=0,
        rejected=[],
    )
    assert m["status"] == "complete" and m["sources_ok"] == 1
