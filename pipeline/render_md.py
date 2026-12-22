"""Render INCIDENTS.md (and ledger/YYYY.md when it grows large) from the dataset.

Every string that came from a source is escaped before it reaches Markdown, so a title
cannot inject links, HTML or formatting. Only http(s) links are written.
"""

from __future__ import annotations

import calendar
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlsplit
from zoneinfo import ZoneInfo

UTC_TZ = ZoneInfo("UTC")
SYDNEY = ZoneInfo("Australia/Sydney")
SEVERITY_ORDER = ("critical", "high", "notable")
STATUS_LABEL = {"confirmed": "confirmed", "alleged": "alleged", "disputed": "disputed"}

# Inline characters that can start markup anywhere in a line. Brackets are escaped, so
# parentheses can never complete a link and are left alone for readability.
_MD_INLINE = re.compile(r"([\\`*_\[\]|~!@])")
# Characters that only matter at the start of a line (lists, headings, quotes, rules).
_MD_LINE_START = re.compile(r"^(\s*)(\d*)([-+#>=.)])")
DISCLAIMER_URL = "https://github.com/harshagv/cyber-incident-ledger#disclaimer"


def escape_md(text: str) -> str:
    """Plain text that renders as itself: no HTML, links, autolinks or formatting."""
    text = re.sub(r"\s+", " ", text).strip()
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_INLINE.sub(r"\\\1", text)
    # stop GitHub's extended autolinks (https://..., www.example) inside fetched text
    text = re.sub(r"(?i)(https?):(//)", r"\1\\:\2", text)
    text = re.sub(r"(?i)\bwww\.", r"www\\.", text)
    # a backslash only escapes punctuation, so "1." becomes "1\." rather than "\1."
    return _MD_LINE_START.sub(lambda m: m.group(1) + m.group(2) + "\\" + m.group(3), text)


def safe_link(url: str) -> str | None:
    """A URL fit for a Markdown link target, or None if it is not plain http(s)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return None
    # percent-encode anything that could end the link or start markup
    return quote(url, safe=":/?#@!$&'*+,;=%~-._").replace("(", "%28").replace(")", "%29")


def display_date(inc: dict) -> str:
    d = inc["date_disclosed"]
    return {"day": d, "month": d[:7], "year": d[:4]}[inc["date_precision"]]


def group_key(inc: dict) -> tuple[str, str]:
    """(year, month heading) for the ledger."""
    year = inc["date_disclosed"][:4]
    if inc["date_precision"] == "year":
        return year, f"{year}, month not known"
    month = int(inc["date_disclosed"][5:7])
    return year, f"{calendar.month_name[month]} {year}"


def anchor(heading: str) -> str:
    """The anchor GitHub generates for a heading."""
    slug = re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
    return slug


def entry_md(inc: dict) -> str:
    # dates are schema-validated (digits and hyphens), so they need no escaping
    parts = [f"**{display_date(inc)}**", f"**{escape_md(inc['title'])}**"]
    parts.append(" ".join(f"`{t}`" for t in inc["incident_types"]))
    parts.append(f"severity: **{inc['severity']}**")
    parts.append(STATUS_LABEL[inc["status"]])
    if inc.get("records_affected"):
        parts.append(f"{inc['records_affected']:,} records")
    if inc.get("cves"):
        shown = inc["cves"][:5]
        more = f" \\+{len(inc['cves']) - 5} more" if len(inc["cves"]) > 5 else ""
        parts.append(", ".join(shown) + more)
    links = []
    for n, src in enumerate(inc["sources"], 1):
        url = safe_link(src["url"])
        if url:
            links.append(f"[{n}]({url} {_title_attr(src['name'])})")
    lines = [
        "- " + " · ".join(parts),
        f"  {escape_md(inc['impact_summary'])}",
        f"  Sources: {' '.join(links)}" if links else "  Sources: none with a usable link",
    ]
    # a trailing backslash is a hard line break in CommonMark and GitHub Markdown
    return "\\\n".join(lines)


def _title_attr(name: str) -> str:
    """Link title shown on hover; quotes and escapes removed so it cannot break out."""
    clean = re.sub(r'["\\<>()\[\]]', "", name)
    return f'"{clean[:120]}"'


def sorted_incidents(incidents: list[dict], order: str) -> list[dict]:
    key = sorted(incidents, key=lambda i: (i["date_disclosed"], i["id"]))
    return list(reversed(key)) if order == "desc" else key


def ledger_body(incidents: list[dict], order: str, heading_level: int = 2) -> str:
    """Year and month sections; heading_level 2 puts years at ##."""
    by_year: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for inc in sorted_incidents(incidents, order):
        year, month = group_key(inc)
        by_year[year][month].append(inc)
    out = []
    h_year, h_month = "#" * heading_level, "#" * (heading_level + 1)
    for year, months in by_year.items():
        out.append(f"{h_year} {year}\n")
        for month, items in months.items():
            out.append(f"{h_month} {month}\n")
            out.extend(entry_md(i) for i in items)
            out.append("")
    return "\n".join(out)


def toc(incidents: list[dict], order: str, link_prefix: str = "") -> str:
    by_year: dict[str, list[str]] = defaultdict(list)
    counts: Counter = Counter()
    for inc in sorted_incidents(incidents, order):
        year, month = group_key(inc)
        counts[year] += 1
        if month not in by_year[year]:
            by_year[year].append(month)
    lines = []
    for year, months in by_year.items():
        target = f"{link_prefix}{year}.md" if link_prefix else f"#{anchor(year)}"
        line = f"- [{year}]({target}) ({counts[year]})"
        if not link_prefix:
            line += ": " + ", ".join(f"[{_month_label(m)}](#{anchor(m)})" for m in months)
        lines.append(line)
    return "\n".join(lines)


def _month_label(heading: str) -> str:
    return "month not known" if heading.endswith("month not known") else heading.split(" ")[0]


def counts_table(title: str, counter: Counter, order: list[str] | None = None) -> str:
    keys = order or [k for k, _ in counter.most_common()]
    rows = [f"| {escape_md(str(k))} | {counter[k]} |" for k in keys if counter[k]]
    return "\n".join([f"| {title} | Entries |", "|---|---:|", *rows])


def header(incidents: list[dict], last_run: datetime, criteria_link: str) -> str:
    years = Counter(i["date_disclosed"][:4] for i in incidents)
    types = Counter(t for i in incidents for t in i["incident_types"])
    sev = Counter(i["severity"] for i in incidents)
    utc = last_run.astimezone(UTC_TZ).strftime("%Y-%m-%d %H:%M UTC")
    syd = last_run.astimezone(SYDNEY).strftime("%Y-%m-%d %H:%M %Z")
    return "\n".join(
        [
            "# Cyber Incident Ledger",
            "",
            "A curated, sourced list of major cybersecurity incidents, from the Morris Worm to the",
            "present. This file is generated from `data/incidents/` and is never edited by hand.",
            f"Entries meet at least one of the [inclusion criteria]({criteria_link}).",
            "",
            "Compiled from public sources on a best-effort basis. It may be incomplete or wrong, and being",
            f"listed is not a finding of fault. See the [disclaimer]({DISCLAIMER_URL}).",
            "",
            f"**{len(incidents)} incidents** · last updated {utc} ({syd})",
            "",
            "<details><summary>Counts by year, type and severity</summary>",
            "",
            counts_table("Severity", sev, list(SEVERITY_ORDER)),
            "",
            counts_table("Type", types),
            "",
            counts_table("Year", years, sorted(years)),
            "",
            "</details>",
            "",
        ]
    )


def latest_section(incidents: dict[str, dict], latest_ids: list[str], limit: int) -> str:
    items = [incidents[i] for i in latest_ids if i in incidents]
    items.sort(key=lambda i: (i["date_disclosed"], i["id"]), reverse=True)
    out = ["## Latest additions", ""]
    if not items:
        out.append("No new incidents in the most recent run.")
    else:
        out.append(f"{len(items)} incident(s) added in the most recent run, newest first.")
        out.append("")
        out.extend(entry_md(i) for i in items[:limit])
        if len(items) > limit:
            out.append(f"\n…and {len(items) - limit} more, listed in the ledger below.")
    return "\n".join(out) + "\n"


def render(
    incidents: dict[str, dict],
    latest_ids: list[str],
    last_run: datetime,
    *,
    order: str = "asc",
    split_bytes: int = 1_000_000,
    latest_limit: int = 50,
) -> dict[str, str]:
    """Return {relative path: content}. INCIDENTS.md is always present."""
    if order not in {"asc", "desc"}:
        raise ValueError("order must be asc or desc")
    items = list(incidents.values())
    head = header(items, last_run, "docs/INCLUSION_CRITERIA.md")
    latest = latest_section(incidents, latest_ids, latest_limit)
    word = "oldest first" if order == "asc" else "newest first"
    single = "\n".join(
        [
            head,
            latest,
            f"## Contents ({word})",
            "",
            toc(items, order),
            "",
            ledger_body(items, order),
        ]
    )
    if len(single.encode("utf-8")) <= split_bytes:
        return {"INCIDENTS.md": single.rstrip() + "\n"}

    files: dict[str, str] = {}
    by_year: dict[str, list[dict]] = defaultdict(list)
    for inc in items:
        by_year[inc["date_disclosed"][:4]].append(inc)
    for year, year_items in by_year.items():
        files[f"ledger/{year}.md"] = (
            "\n".join(
                [
                    f"# Cyber Incident Ledger: {year}",
                    "",
                    f"{len(year_items)} incidents, {word}. Back to the [index](../INCIDENTS.md).",
                    "",
                    ledger_body(year_items, order, heading_level=2).replace(f"## {year}\n", "", 1),
                ]
            ).rstrip()
            + "\n"
        )
    files["INCIDENTS.md"] = (
        "\n".join(
            [
                head,
                latest,
                f"## Ledger by year ({word})",
                "",
                "The full ledger is split by year because it is larger than one file should be.",
                "",
                toc(items, order, link_prefix="ledger/"),
            ]
        ).rstrip()
        + "\n"
    )
    return files


def write(root: Path, files: dict[str, str]) -> list[Path]:
    """Write the rendered files and remove ledger/ year files that are no longer produced."""
    written = []
    ledger_dir = root / "ledger"
    keep = {root / rel for rel in files}
    if ledger_dir.exists():
        for old in ledger_dir.glob("*.md"):
            if old not in keep:
                old.unlink()
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists() or path.read_text(encoding="utf-8") != content:
            path.write_text(content, encoding="utf-8")
            written.append(path)
    if ledger_dir.exists() and not any(ledger_dir.iterdir()):
        ledger_dir.rmdir()
    return written
