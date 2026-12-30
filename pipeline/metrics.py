"""What a run read, found, turned away and could not read.

A workflow that ends in green says the code ran. It does not say that every source answered, that
the feeds reached back to the last run, or that the number of reports looked normal. This module
measures those, writes them to data/run_history.json (the last MAX_RUNS runs) and
data/run_report.json, and shows them on the run's page on GitHub with a warning for each gap.

A run is `complete` when every enabled source answered in full, otherwise `partial`.
"""

from __future__ import annotations

import os
from collections import Counter
from datetime import datetime
from statistics import median

from collectors.runner import RunOutput

from .normalise import iso

HISTORY = "run_history.json"
MAX_RUNS = 90
BASELINE_RUNS = 10  # compare a run with this many before it
MIN_BASELINE = 3
LOW = 0.4  # warn below this share of the usual number
EXPECTED_HOURS = 24
LATE_HOURS = 30


def last_worked(health: dict | None) -> dict[str, datetime]:
    """When each source last answered, so that a feed can be read back to that point."""
    out = {}
    for row in (health or {}).get("sources", []):
        try:
            out[row["source"]] = datetime.fromisoformat(str(row.get("last_ok")))
        except ValueError:
            continue  # it has never worked
    return out


def _low(now_value: int, before: list[int]) -> bool:
    usual = [v for v in before if v is not None][-BASELINE_RUNS:]
    return len(usual) >= MIN_BASELINE and median(usual) >= 5 and now_value < LOW * median(usual)


def build(
    run: RunOutput,
    *,
    now: datetime,
    duration: float,
    previous_run: datetime | None,
    history: dict | None,
    created: int,
    updated: int,
    attached: int,
    duplicates: int,
    leads_listed: int,
    new_leads: int,
    rejected: list[dict],
    triage: dict | None = None,
    partial_selection: bool = False,
) -> dict:
    """This run's figures and warnings, as stored in the history."""
    results = sorted(run.results.values(), key=lambda r: (r.tier, r.source))
    active = [r for r in results if r.status not in {"disabled", "by-hand"}]
    before = [r for r in (history or {}).get("runs", []) if not r.get("only_some_sources")]
    skipped = Counter()
    for r in results:
        skipped.update(r.skipped)
    repeated = skipped.pop("repeats another search result", 0)
    # reports turned away for a reason are in `rejected`; the rest were never candidates
    reasons = Counter(r["reason"] for r in rejected)
    not_candidates = {k: v for k, v in skipped.items() if k not in reasons}
    news = [r for r in active if r.tier == 3]

    warnings = []
    for r in active:
        if r.status == "failed":
            warnings.append(f"{r.source} failed: {r.error}")
        elif r.status == "skipped":
            warnings.append(f"{r.source} was skipped: {r.error}")
        warnings += [f"{r.source}: {w}" for w in r.warnings]
        usual = [b.get("items_by_source", {}).get(r.source) for b in before]
        if r.status == "ok" and _low(r.items_seen, usual):
            warnings.append(f"{r.source} returned {r.items_seen} items, far fewer than usual")
    read = sum(r.items_seen for r in news)
    candidates = sum(len(r.candidates) for r in news)
    if not partial_selection:
        for label, value, key in (
            ("news reports read", read, "news_reports_read"),
            ("incident reports found", candidates, "news_candidates"),
        ):
            if _low(value, [b.get(key) for b in before]):
                warnings.append(f"only {value} {label}, far fewer than usual")
    gap = (now - previous_run).total_seconds() / 3600 if previous_run else None
    if gap and gap > LATE_HOURS:
        warnings.append(f"the last run was {gap:.0f} hours ago; one a day is expected")
    if triage and triage.get("failed_batches"):
        warnings.append(
            f"AI second look failed for {triage['failed_batches']} of {triage['batches']} batches"
        )

    whole = all(r.status == "ok" and not r.warnings for r in active)
    return {
        "at": iso(now),
        "status": "complete" if whole else "partial",
        "only_some_sources": partial_selection,
        "hours_since_last_run": round(gap, 1) if gap is not None else None,
        "duration_seconds": round(duration, 1),
        "sources_ok": sum(r.status == "ok" for r in active),
        "sources_failed": sorted(r.source for r in active if r.status == "failed"),
        "sources_skipped": sorted(r.source for r in active if r.status == "skipped"),
        "sources_incomplete": sorted(r.source for r in active if r.status == "ok" and r.warnings),
        "requests": sum(r.requests for r in results),
        "retries": sum(r.retries for r in results),
        "items_read": sum(r.items_seen for r in active),
        "items_by_source": {r.source: r.items_seen for r in active if r.status == "ok"},
        "news_reports_read": read,
        "news_candidates": candidates,
        "candidates": sum(len(r.candidates) for r in active),
        "attached_to_entries": attached,
        "duplicates": duplicates + repeated,
        "new_entries": created,
        "updated_entries": updated,
        "new_leads": new_leads,
        "leads_listed": leads_listed,
        "rejected": sum(reasons.values()),
        "rejected_by_reason": dict(reasons.most_common()),
        "not_candidates": sum(not_candidates.values()),
        "not_candidates_by_reason": dict(sorted(not_candidates.items(), key=lambda kv: -kv[1])),
        "ai_second_look": triage,
        "warnings": warnings,
    }


def append(history: dict | None, row: dict) -> dict:
    return {"kept_runs": MAX_RUNS, "runs": [*(history or {}).get("runs", []), row][-MAX_RUNS:]}


def _plain(text: str) -> str:
    """Error text on the run page: no markup and no line breaks."""
    return " ".join(str(text).split()).replace("`", "'").replace("|", "/").replace("<", "(").replace(">", ")")


def summary(m: dict) -> str:
    """The run's page on GitHub, in Markdown."""
    total = m["sources_ok"] + len(m["sources_failed"]) + len(m["sources_skipped"])
    rows = [
        ("Sources that answered", f"{m['sources_ok']} of {total}"),
        ("Failed", ", ".join(m["sources_failed"]) or "none"),
        ("Answered in part", ", ".join(m["sources_incomplete"]) or "none"),
        ("Items read (news reports)", f"{m['items_read']:,} ({m['news_reports_read']:,})"),
        ("Possible incidents", f"{m['candidates']:,}"),
        ("New entries, updated entries", f"{m['new_entries']}, {m['updated_entries']}"),
        ("New leads, leads waiting for an editor", f"{m['new_leads']}, {m['leads_listed']}"),
        ("Duplicates", f"{m['duplicates']:,}"),
        ("Turned away, with the reason logged", f"{m['rejected']:,}"),
        ("Requests, retries", f"{m['requests']:,}, {m['retries']:,}"),
        ("Time taken", f"{m['duration_seconds'] / 60:.1f} min"),
    ]
    out = [f"### Discovery: {m['status']}", "", "| | |", "|---|---|"]
    out += [f"| {k} | {_plain(v)} |" for k, v in rows]
    if m["rejected_by_reason"]:
        out += ["", "**Why reports were turned away** (`data/rejected_leads.json`)", ""]
        out += [f"- {n:,}: {_plain(k)}" for k, n in m["rejected_by_reason"].items()]
    if m["warnings"]:
        out += ["", "**Gaps in this run**", ""] + [f"- {_plain(w)}" for w in m["warnings"]]
    return "\n".join(out) + "\n\n"


def _command(text: str) -> str:
    """Escape text for a GitHub workflow command, so that it cannot start another one."""
    return _plain(text).replace("%", "%25").replace("::", ": ")


def publish(m: dict) -> None:
    """Print the warnings, and inside GitHub Actions show them and the summary on the run's page."""
    on_github = os.environ.get("GITHUB_ACTIONS") == "true"
    for w in m["warnings"]:
        print(
            f"::warning title=Incomplete discovery::{_command(w)}" if on_github else f"warning: {_plain(w)}"
        )
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(summary(m))
