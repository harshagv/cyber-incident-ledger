"""Failure counts per source, and the alert that reports official sources that keep failing."""

import json

from conftest import NOW

from collectors.base import CollectorResult
from collectors.runner import RunOutput
from pipeline import health_alert, run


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
