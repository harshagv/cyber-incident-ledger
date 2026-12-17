from datetime import UTC, datetime, timedelta

import pytest

from pipeline import gate

NOW = datetime(2026, 12, 18, 19, 23, tzinfo=UTC)


@pytest.mark.parametrize(
    "hours_ago,force,expected",
    [(69.9, False, False), (70, False, True), (100, False, True), (1, True, True), (0, False, False)],
)
def test_seventy_hour_gate(hours_ago, force, expected):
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
    monkeypatch.delenv("FORCE", raising=False)
    gate.main(["--data", str(tmp_path)])
    assert out.read_text() == "run=false\n"
    monkeypatch.setenv("FORCE", "true")
    gate.main(["--data", str(tmp_path)])
    assert out.read_text().splitlines()[-1] == "run=true"
