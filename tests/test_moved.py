"""Links to an entry keep working after its disclosure month, and so its address, changes."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from conftest import NOW
from test_pipeline import NEWS, base_incident, filing, offline_run, rec

from pipeline import moved, review, run, store, validate
from pipeline.dedupe import MergeLog


def put(existing, record, old_ids=None):
    log = MergeLog(Path("/dev/null"), NOW)
    return run.process(existing, [rec(record, signals={"item_1_05": True})], NOW, log, old_ids)


def test_an_earlier_filing_moves_the_entry_and_records_its_old_address():
    old = "2026-08-example-health-llc-discloses-incident"
    first = filing("HHS", "2026-08-14", "Example Health LLC", old)
    entries, out = put({old: first}, filing("SEC", "2026-07-02", "Example Health Corp.", "x"))
    current = "2026-07-example-health-llc-discloses-incident"
    assert list(entries) == [current] and out.renamed == {old: current}
    assert moved.update({}, out.renamed, entries) == {old: current}


def test_old_addresses_lead_straight_to_the_current_one():
    entries = {"2026-05-a": {}, "2026-04-b": {}}
    before = {"2026-07-a": "2026-06-a", "2026-08-b": "2026-04-b"}
    after = moved.update(before, {"2026-06-a": "2026-05-a"}, entries)
    assert after == {"2026-06-a": "2026-05-a", "2026-07-a": "2026-05-a", "2026-08-b": "2026-04-b"}
    # an entry that moves back is at the address itself, which then forwards nowhere
    back = moved.update(after, {"2026-05-a": "2026-06-a"}, {"2026-06-a": {}, "2026-04-b": {}})
    assert back == {"2026-05-a": "2026-06-a", "2026-07-a": "2026-06-a", "2026-08-b": "2026-04-b"}


def test_another_incident_never_takes_an_old_address():
    new = filing("SEC", "2026-08-20", "Example Health Corp.", "x")
    free, _ = put({}, copy.deepcopy(new))
    (wanted,) = free
    elsewhere = base_incident(id="2026-01-elsewhere", date_disclosed="2026-01-05", title="Elsewhere")
    entries, _ = put({elsewhere["id"]: elsewhere}, new, {wanted: elsewhere["id"]})
    assert set(entries) == {elsewhere["id"], f"{wanted}-2"}


@pytest.mark.parametrize(
    ("old", "new", "problem"),
    [
        ("2026-08-gone", "2026-07-here", None),
        ("2026-08-gone", "2026-07-missing", "there is no entry"),
        ("2026-07-here", "2026-07-here", "an entry has this id"),
        ("../../about", "2026-07-here", "not an entry id"),
        ("2026-08-gone", ["2026-07-here"], "there is no entry"),
    ],
)
def test_bad_forwarding_is_reported(old, new, problem):
    found = moved.problems({old: new}, {"2026-07-here": {}})
    assert (found == []) if problem is None else any(problem in p for p in found)


def test_a_file_in_the_wrong_shape_stops_the_run(tmp_path):
    path = tmp_path / moved.MOVED
    assert moved.load(path) == {}
    path.write_text('{"2026-08-gone": "2026-07-here"}')
    with pytest.raises(ValueError, match="expected"):
        moved.load(path)


def test_a_run_writes_the_old_address_and_keeps_it(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "run_collectors", lambda **kw: offline_run(news_extra=NEWS))
    monkeypatch.setattr(run, "datetime", type("D", (), {"now": staticmethod(lambda tz=None: NOW)}))
    folder = tmp_path / "incidents"
    assert run.main(["--data", str(tmp_path)]) == 0
    assert moved.load(tmp_path / moved.MOVED) == {}
    # as if the ledger had first known only a later filing by the same company
    inc = next(e for e in store.load_all(folder).values() if "2026-02" <= e["id"][:7] <= "2026-10")
    late = f"{inc['id'][:5]}{int(inc['id'][5:7]) + 1:02}{inc['id'][7:]}"
    store.remove(inc["id"], folder)
    store.write(inc | {"id": late, "date_disclosed": f"{late[:7]}-01"}, folder)
    for _ in range(2):  # the second run has nothing to move and must not forget
        assert run.main(["--data", str(tmp_path)]) == 0
        assert inc["id"] in store.load_all(folder) and late not in store.load_all(folder)
        assert moved.load(tmp_path / moved.MOVED) == {late: inc["id"]}


def test_a_decision_may_name_an_entry_by_its_old_id():
    path = store.DATA / review.DECISIONS
    named = next(d["entry"] for d in review.load_decisions(path).values() if d["decision"] == "added")
    entries = store.load_all()
    entries["2026-01-new-address"] = entries.pop(named)
    assert review.decision_problems(path, entries)
    assert review.decision_problems(path, entries, {named: "2026-01-new-address"}) == []


def test_every_move_in_the_log_is_forwarded():
    entries, old_ids = store.load_all(), moved.load(store.DATA / moved.MOVED)
    assert moved.problems(old_ids, entries) == []
    lines = (store.DATA / "merge_log.jsonl").read_text(encoding="utf-8").splitlines()
    log = {r["id"]: r["to"] for r in map(json.loads, lines) if r["action"] == "rename"}
    assert len(log) >= 9
    for old in log:
        assert old in entries or old in old_ids or old_target_removed(log, old, entries), old


def old_target_removed(log: dict, old: str, entries: dict) -> bool:
    """True when an editor has since removed the entry, so there is nowhere to forward to."""
    seen = set()
    while old in log and old not in seen:
        seen.add(old)
        old = log[old]
    return old not in entries


def test_the_repository_is_valid():
    assert validate.main([]) == 0
