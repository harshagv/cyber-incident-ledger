"""Tell editors which leads are ready to check, so that a found incident is not left waiting.

    python -m pipeline.lead_alert --body leads.md

Reads data/review_list.json. Finding a report is no use if nobody hears of it: a police force's own
statement once sat on the list for two weeks. This writes an issue that is updated after each run,
with the leads nobody has checked yet and that have something to check: an official page, a
statement by the organisation, or reports from at least MIN_ORIGINS separate origins. Leads that
rest on an attacker's claim alone are left out, because an issue is read more widely than a file.

Writes the issue text to --body and, inside GitHub Actions, ready=<count> to $GITHUB_OUTPUT.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

# standard library only: the workflow runs this without installing dependencies
DATA = Path(__file__).resolve().parents[1] / "data"
MIN_ORIGINS = 2
MAX_ROWS = 60
OFFICIAL = "official page linked"
CONFIRMED = "confirmed by the organisation, according to a report"
CLAIMED = "attacker's claim only"


def ready(listed: dict) -> list[dict]:
    """Unchecked leads worth an editor's time, in the order of the review list."""
    return [
        i
        for i in listed.get("items", [])
        if not i.get("last_check")
        and i.get("verification") != CLAIMED
        and (i.get("verification") in {OFFICIAL, CONFIRMED} or i.get("separate_origins", 0) >= MIN_ORIGINS)
    ]


def _code(text, limit: int = 80) -> str:
    """Untrusted text as inline code: no markup, links, mentions or table breaks."""
    return "`" + (re.sub(r"[`|\s]+", " ", str(text or "-")).strip()[:limit] or "-") + "`"


def _link(label: str, url: str) -> str:
    if not re.fullmatch(r"https?://[^\s<>()|`\"']{4,500}", str(url)):
        return label
    return f"[{label}](<{url}>)"


def body(listed: dict) -> str:
    rows, total = ready(listed), len(listed.get("items", []))
    lines = [
        f"**{listed.get('disclaimer', '')}**",
        "",
        f"{len(rows)} of {total} leads have something to check and no decision yet.",
        "",
        "| Organisation | Country | How far verified | Check | Last reported | Links |",
        "|---|---|---|---|---|---|",
    ]
    for i in rows[:MAX_ROWS]:
        links = [_link("official page", u) for u in i.get("official_pages", [])[:1]]
        links += [_link(f"report {n}", r["url"]) for n, r in enumerate(i.get("reports", [])[:3], 1)]
        checks = ", ".join(c for c in i.get("check", []) if re.fullmatch(r"C\d{1,2}", c)) or "all"
        lines.append(
            f"| {_code(i['organisation'])} | {_code(i.get('country'))} | {_code(i.get('verification'))} "
            f"| {checks} | {_code(i.get('last_reported'))} | {', '.join(links)} |"
        )
    if len(rows) > MAX_ROWS:
        lines.append(f"\n{len(rows) - MAX_ROWS} more are in `data/review_list.json`.")
    lines += [
        "",
        "Find the filing, the organisation's own notice or the government statement, then record what",
        "you found with `python -m pipeline.review decide <id> added|rejected|waiting --reason ...`.",
        "A checked lead leaves this issue. News alone never creates an entry.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=DATA)
    ap.add_argument("--body", type=Path, required=True)
    args = ap.parse_args(argv)
    listed = json.loads((args.data / "review_list.json").read_text(encoding="utf-8"))
    args.body.write_text(body(listed), encoding="utf-8")
    n = len(ready(listed))
    print(f"leads ready to check: {n}")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"ready={n}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
