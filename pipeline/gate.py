"""Decide whether the scheduled update should run.

    python -m pipeline.gate [--force]

The workflow is scheduled once a day; this gate lets a run through only when the last successful
run (data/.last_run) is at least MIN_HOURS old, or when forced. It stops a second run soon after
one that was started late or by hand, and never the next day's. It prints the reason and,
inside GitHub Actions, writes run=true|false to $GITHUB_OUTPUT. A skipped run also says so on
its summary page ($GITHUB_STEP_SUMMARY), because GitHub marks it as a success either way.
"""

from __future__ import annotations

import argparse
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

# standard library only: the workflow runs this before installing dependencies
DATA = Path(__file__).resolve().parents[1] / "data"

# Lets every daily trigger through. GitHub starts scheduled runs late, by an amount that changes
# from day to day, so two runs can begin much less than 24 hours apart: a run that is five hours
# late is followed by one that is on time. With a limit of 12 hours, a start can be up to 12 hours
# late before the next day's run is lost.
MIN_HOURS = 12
_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def last_run(path: Path) -> datetime | None:
    try:
        text = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None
    if not _STAMP.match(text):
        return None  # unreadable marker: treat as never run, so the update goes ahead
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def decide(
    previous: datetime | None, now: datetime, force: bool, min_hours: int = MIN_HOURS
) -> tuple[bool, str]:
    if force:
        return True, "forced run"
    if previous is None:
        return True, "no previous run recorded"
    if previous > now + timedelta(minutes=5):
        return True, f"last run {previous:%Y-%m-%dT%H:%MZ} is in the future; running to repair it"
    age = now - previous
    hours = age.total_seconds() / 3600
    if age >= timedelta(hours=min_hours):
        return True, f"last run {hours:.1f} h ago (gate {min_hours} h)"
    return False, f"last run {hours:.1f} h ago, under the {min_hours} h gate; skipping"


def skipped_summary(previous: datetime, min_hours: int = MIN_HOURS) -> str:
    due = previous + timedelta(hours=min_hours)
    sydney = ZoneInfo("Australia/Sydney")

    def both(moment: datetime) -> str:
        return f"{moment.astimezone(sydney):%d %b %Y, %H:%M %Z} ({moment:%d %b, %H:%M} UTC)"

    return (
        "### Skipped: no update was due\n\n"
        f"- Last update: {both(previous)}\n"
        f"- Next update: the daily run that starts after {both(due)}\n\n"
        "To update now, start the workflow by hand with **force** ticked. "
        "Re-running this run does not force it.\n"
    )


def truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--data", type=Path, default=DATA)
    args = ap.parse_args(argv)
    force = args.force or truthy(os.environ.get("FORCE"))
    previous = last_run(args.data / ".last_run")
    run, reason = decide(previous, datetime.now(UTC), force)
    print(f"gate: {'run' if run else 'skip'} ({reason})")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"run={'true' if run else 'false'}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary and previous and not run:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(skipped_summary(previous))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
