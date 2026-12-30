"""Generate docs/SOURCES.md from config/sources.yaml.

    python -m tools.sources_doc [--check]

CI regenerates the file and fails if it differs from the committed copy.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "config" / "sources.yaml"
OUT = ROOT / "docs" / "SOURCES.md"

TIERS = {
    1: "Tier 1: government advisories and official vulnerability data",
    2: "Tier 2: regulators, breach datasets, filings and frameworks",
    3: "Tier 3: news (discovery only)",
}
ROLES = {
    "primary": "creates entries",
    "enrichment": "adds data to existing entries",
    "corroboration": "adds sources, can confirm status",
    "discovery": "leads for the review list; never creates entries",
}

HEADER = """# Sources

<!-- Generated from config/sources.yaml by `python -m tools.sources_doc`. Do not edit by hand. -->

Every entry in the ledger cites at least one of these sources. The collectors follow the same rules
for all of them:

- **Identify honestly.** Every request sends a descriptive User-Agent
  (`{user_agent}`); SEC EDGAR also gets the contact address it asks for.
- **Be gentle.** Each source has a rate limit the collector never exceeds, plus a timeout
  ({timeout} s), a response-size cap ({max_mb} MB unless noted) and at most {retries} retries
  with backoff.
- **Respect terms and robots.txt.** A source is enabled only after its terms of use and robots.txt
  have been read. Paywalled content is never fetched.
- **Store little.** Only a headline, a summary of at most 50 words written in our own words, and
  links are kept. Article text is never copied. Leak sites and leaked data are never linked.
- **Treat everything as untrusted.** Responses are parsed strictly and validated against the
  schema before anything is written.

A source that moves, changes format or starts needing a paid key is disabled with a reason, and
the run carries on without it. Live results of every run are in `data/source_health.json`.
"""

BY_HAND = """
## Sources read by hand

These sites refuse the scheduled run. We do not disguise the requests to get past that, so a
maintainer reads them on their own computer every two weeks. Their feeds go back about three months,
so nothing is lost in between, and an issue on GitHub says when a check is due. Pull first, look at
the result with `git diff`, then commit it. Reading one source leaves the daily run's timing alone.
"""

ADDING = """
## Adding a source

1. Read the source's terms of use and robots.txt. If automated access or reuse of headlines and
   links is not allowed, stop here.
2. Add an entry to `config/sources.yaml` with its tier, role, rate limit and `terms_url`. A news source is
   always tier 3 with role `discovery`: news supplies leads, never entries or facts.
3. Write a collector in `collectors/` (subclass `Collector`; see `collectors/base.py`) that turns
   the response into candidates without copying article text.
4. Record a fixture with `python -m tools.record_fixtures <name>` and add tests in
   `tests/test_collectors.py`. The suite runs offline against fixtures.
5. Run `python -m tools.sources_doc` to update this page, then open a pull request.
"""


def cell(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def render(registry: dict) -> str:
    d = registry["defaults"]
    out = [
        HEADER.format(
            user_agent=d["user_agent"],
            timeout=d["timeout_seconds"],
            max_mb=d["max_response_bytes"] // 1_000_000,
            retries=d["retries"],
        )
    ]
    sources = registry["sources"]
    for tier, heading in TIERS.items():
        rows = [s for s in sources if s["tier"] == tier]
        if not rows:
            continue
        out += [f"## {heading}", "", "| Source | Role | Criteria | Rate limit | Needs | Status | Terms |"]
        out.append("|---|---|---|---|---|---|---|")
        for s in rows:
            rl = s["rate_limit"]
            rate = f"{rl['requests']} per {rl['per_seconds']} s"
            needs = f"`{s['key_env']}`" if s.get("key_env") else ("key" if s["needs_key"] else "nothing")
            if s.get("by_hand"):
                status = "[read by hand](#sources-read-by-hand)"
            elif s["enabled"]:
                status = "enabled"
            else:
                status = f"disabled: {cell(s.get('disabled_reason', 'no reason given'))}"
            crit = ", ".join(s.get("criteria") or []) or "none"
            # endpoints are shown as code, not links: an API base URL is not a page to check
            name = f"{cell(s['title'])}<br>`{cell(s['url'])}`"
            role = ROLES.get(s["role"], s["role"])
            out.append(
                f"| {name} | {role} | {crit} | {rate} | {needs} | {status} | [terms]({s['terms_url']}) |"
            )
        out.append("")
    by_hand = [s for s in sources if s.get("by_hand")]
    if by_hand:
        out += [BY_HAND.strip("\n"), "", "| Source | Why | How |", "|---|---|---|"]
        for s in by_hand:
            how = cell(s["by_hand_steps"]).format(command=f"`python -m pipeline.run --only {s['name']}`")
            out.append(f"| {cell(s['title'])} | {cell(s['by_hand'])} | {how} |")
        out.append("")
    if registry.get("not_used"):
        out += ["## Read and not used", "", "| Source | Why |", "|---|---|"]
        out += [f"| {cell(s['name'])} | {cell(s['why'])} |" for s in registry["not_used"]]
        out.append("")
    out.append(ADDING.lstrip("\n"))
    return "\n".join(out).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="exit 1 if docs/SOURCES.md is out of date")
    args = ap.parse_args(argv)
    text = render(yaml.safe_load(REGISTRY.read_text(encoding="utf-8")))
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print("docs/SOURCES.md is out of date: run python -m tools.sources_doc", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
