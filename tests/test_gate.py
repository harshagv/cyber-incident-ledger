from datetime import UTC, datetime, timedelta

import pytest

from pipeline import gate

NOW = datetime(2026, 12, 18, 19, 23, tzinfo=UTC)


@pytest.mark.parametrize(
    "hours_ago,force,expected",
    [
        (27.8, False, False),  # the next day's run, even when it starts hours later
        (35.9, False, False),
        (36, False, True),
        (44.7, False, True),  # two days on, when the first run started late and this one did not
        (47.5, False, True),
        (100, False, True),
        (1, True, True),
        (0, False, False),
    ],
)
def test_two_day_gate(hours_ago, force, expected):
    assert gate.decide(NOW - timedelta(hours=hours_ago), NOW, force)[0] is expected


def test_missing_or_garbled_marker_runs(tmp_path):
    assert gate.last_run(tmp_path / ".last_run") is None
    (tmp_path / ".last_run").write_text("yesterday; rm -rf /\n")
    assert gate.last_run(tmp_path / ".last_run") is None
    assert gate.decide(None, NOW, False)[0] is True


def test_future_marker_does_not_block_forever():
    assert gate.decide(NOW + timedelta(days=30), NOW, False)[0] is True


def test_writes_github_output(tmp_path, monkeypatch):
    (tmp_path / ".last_run").write_text(datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") + "\n")
    out = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)  # keep CI's own summary page clean
    monkeypatch.delenv("FORCE", raising=False)
    gate.main(["--data", str(tmp_path)])
    assert out.read_text() == "run=false\n"
    monkeypatch.setenv("FORCE", "true")
    gate.main(["--data", str(tmp_path)])
    assert out.read_text().splitlines()[-1] == "run=true"


def test_a_skipped_run_says_so_on_its_summary_page(tmp_path, monkeypatch):
    marker, summary = tmp_path / ".last_run", tmp_path / "summary"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("FORCE", raising=False)
    marker.write_text(datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") + "\n")
    gate.main(["--data", str(tmp_path), "--force"])
    assert not summary.exists()  # a run that goes ahead is reported once its commit is pushed
    gate.main(["--data", str(tmp_path)])
    assert summary.read_text().startswith("### Skipped")


def test_the_summary_gives_the_next_due_time_in_both_time_zones():
    text = gate.skipped_summary(datetime(2026, 12, 24, 23, 39, 5, tzinfo=UTC))
    assert "Last update: 25 Dec 2026, 10:39 AEDT (24 Dec, 23:39 UTC)" in text
    assert "starts after 26 Dec 2026, 22:39 AEDT (26 Dec, 11:39 UTC)" in text


def test_the_workflow_names_the_same_limit_as_the_gate():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    workflow = (root / ".github/workflows/update-incidents.yml").read_text(encoding="utf-8")
    assert workflow.count(f"{gate.MIN_HOURS} hours") == 2


def test_gate_needs_only_the_standard_library():
    """The update workflow runs the gate before installing dependencies."""
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    code = (
        "import sys; sys.modules['yaml'] = None; sys.modules['httpx'] = None; "
        "sys.modules['jsonschema'] = None; import pipeline.gate"
    )
    done = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
