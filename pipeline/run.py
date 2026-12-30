"""Run the whole update: collect -> enrich -> normalise -> dedupe -> score -> validate -> write.

    python -m pipeline.run                      # incremental run, default lookback
    python -m pipeline.run --backfill           # also walk CISA's sitemap for older advisories
    python -m pipeline.run --lookback-months 6 --only cisa_kev,nvd,epss --dry-run

News never creates an entry and never supplies a fact. A report about an incident at a named
organisation goes to data/review_list.json, where an editor looks for the official source (see
pipeline/review.py). A report that goes no further is logged with the reason in
data/rejected_leads.json (pipeline/rejections.py), and every run is measured in
data/run_history.json (pipeline/metrics.py). Feeds hold only their newest items, so an unmatched
report is also kept in data/news_pending.json (link and derived facts, never article text) for
NEWS_MEMORY_DAYS, and is attached if an official source creates the entry in that time.

Exit status:
    0  success (data written unless --dry-run)
    2  every Tier 1 source failed: nothing written
    3  validation failed: nothing written
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from collectors.base import Candidate, safe_url
from collectors.runner import RunOutput, load_registry, run_collectors
from collectors.signals import INCIDENT, victims_from_headline

from . import (
    criteria,
    enrich,
    gate,
    llm_summary,
    metrics,
    moved,
    rejections,
    review,
    scoring,
    seed,
    store,
    triage,
    validate,
)
from .dedupe import Index, MergeLog, merge
from .normalise import Record, iso, make_id, to_record

log = logging.getLogger("pipeline")

DEFAULT_LOOKBACK_MONTHS = 24
MAX_EXCLUDED_EXAMPLES = 300
NEWS_MEMORY_DAYS = 14
NEWS_PENDING = "news_pending.json"
MAX_NEWS_PENDING = 500
PENDING_SIGNALS = (
    "outlet",
    "records_claimed",
    "outage",
    "sectors",
    "nation_state",
    "headline",
    "incident",
    "origin",
    "disclosed",
    "region",
    "how",
    "country",
    "official_url",
)


def months_before(now: datetime, months: int) -> date:
    y, m = now.year, now.month - months
    while m <= 0:
        y, m = y - 1, m + 12
    day = min(now.day, 28)
    return date(y, m, day)


@dataclass
class Outcome:
    created: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    renamed: dict[str, str] = field(default_factory=dict)
    excluded: list[dict] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    late_follow_ups: list[dict] = field(default_factory=list)
    per_source: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    errors: dict[str, list[str]] = field(default_factory=dict)
    excluded_reasons: Counter = field(default_factory=Counter)
    changed_fields: dict[str, set] = field(default_factory=lambda: defaultdict(set))


def _exclude(out: Outcome, rec: Record, reason: str) -> None:
    out.per_source[rec.origin]["excluded"] += 1
    out.excluded_reasons[reason] += 1
    out.rejected.append(
        {
            "source": rec.origin,
            "url": rec.incident["sources"][0]["url"] if rec.incident["sources"] else None,
            "date": rec.incident["date_disclosed"],
            "headline": rec.incident["title"],
            "stage": "criteria",
            "reason": reason,
        }
    )
    if len(out.excluded) < MAX_EXCLUDED_EXAMPLES:
        out.excluded.append(
            {
                "source": rec.origin,
                "title": rec.incident["title"],
                "date": rec.incident["date_disclosed"],
                "reason": reason,
                "url": rec.incident["sources"][0]["url"] if rec.incident["sources"] else None,
            }
        )


def process(
    existing: dict[str, dict],
    records: list[Record],
    now: datetime,
    merge_log: MergeLog,
    old_ids: dict[str, str] | None = None,
) -> tuple[dict[str, dict], Outcome]:
    """Fold records into the existing entries. Returns (entries, outcome).

    old_ids are the ids that entries once had. No other entry may take one, or links to the old
    address would open the wrong incident.
    """
    entries = dict(existing)
    old_ids = old_ids or {}
    index = Index(entries)
    out = Outcome()
    signals: dict[str, dict] = defaultdict(dict)
    touched: set[str] = set()
    taken = set(entries)

    def fold_signals(eid: str, rec: Record) -> None:
        if not criteria.has_official_source(rec.incident):
            return  # a word in a news story must not earn an entry a criterion
        s = signals[eid]
        for k, v in rec.signals.items():
            if k in {"match_text", "headline"}:
                continue
            if isinstance(v, bool):
                s[k] = s.get(k, False) or v
            elif isinstance(v, list):
                s[k] = sorted(set(s.get(k, [])) | set(v))
            elif v and not s.get(k):
                s[k] = v

    def do_merge(eid: str, rec: Record, reason: str) -> None:
        inc = entries[eid]
        index.remove(inc)
        if "C8" in inc.get("criteria_met", []):  # curated landmark dates are never moved
            rec.incident["date_disclosed"] = max(rec.incident["date_disclosed"], inc["date_disclosed"])
        changed = merge(inc, rec, now)
        index.add(inc)
        fold_signals(eid, rec)
        out.per_source[rec.origin]["merged"] += 1
        if changed:
            touched.add(eid)
            out.changed_fields[eid] |= set(changed)
            merge_log.write("merge", eid, rec, reason=reason, fields=changed)
            if "status" in changed:
                merge_log.write("upgrade", eid, rec, to="confirmed")

    def do_create(rec: Record, met: set[str]) -> None:
        inc = rec.incident
        inc["id"] = make_id(inc["date_disclosed"], inc["title"], set(entries) | set(old_ids))
        inc["criteria_met"] = sorted(met)
        entries[inc["id"]] = inc
        index.add(inc)
        fold_signals(inc["id"], rec)
        touched.add(inc["id"])
        out.created.append(inc["id"])
        out.per_source[rec.origin]["created"] += 1
        merge_log.write("create", inc["id"], rec, criteria=inc["criteria_met"])

    by_role = defaultdict(list)
    for rec in records:
        by_role[rec.role].append(rec)
        out.per_source[rec.origin]["candidates"] += 1

    # 1. primary records: strongest tier first, then oldest first
    unplaced: list[Record] = []
    for rec in sorted(by_role["primary"], key=lambda r: (r.tier, r.incident["date_disclosed"])):
        hit = index.match(rec)
        if hit:
            do_merge(hit[0], rec, hit[1])
            continue
        met = criteria.derive(rec.incident, rec.signals)
        if not met:
            unplaced.append(rec)
            continue
        do_create(rec, met)
    # A record that meets no criterion on its own may belong to an entry that a later
    # record created or extended (for example a KEV CVE that a CERT advisory links to an
    # earlier one). Retry until nothing more attaches, so a re-run finds nothing new.
    while unplaced:
        still = [rec for rec in unplaced if not index.match(rec)]
        for rec in unplaced:
            if rec not in still:
                hit = index.match(rec)
                do_merge(hit[0], rec, hit[1])
        if len(still) == len(unplaced):
            break
        unplaced = still
    for rec in unplaced:
        _exclude(out, rec, "meets no inclusion criterion")
        taken.discard(rec.id)

    # 2. corroboration: attach to an existing entry or drop
    for rec in by_role["corroboration"]:
        hit = index.match(rec)
        if hit:
            do_merge(hit[0], rec, hit[1])
        else:
            _exclude(out, rec, "corroborating item with no matching entry")

    # 3. news discovery: attach a link to an existing entry, or hold the report. News never
    #    creates an entry, however many outlets carry it: see pipeline/review.py.
    for rec in by_role["discovery"]:
        hit = index.match(rec, follow_up=True)
        if hit and rec.signals.get("lead_only"):  # found by searching: never a source of an entry
            out.per_source[rec.origin]["duplicates"] += 1
            continue
        if hit:
            if "follow-up" in hit[1]:  # an editor should rule out a second, separate incident
                out.late_follow_ups.append(
                    {"entry": hit[0], "reason": hit[1], "url": rec.incident["sources"][0]["url"]}
                )
            rec.role = "corroboration"
            do_merge(hit[0], rec, hit[1])
            continue
        taken.discard(rec.id)
        rec.held = True
        out.per_source[rec.origin]["unmatched"] += 1

    # 4. criteria, severity, ids for every touched entry
    for eid in sorted(touched):
        inc = entries[eid]
        met = set(inc.get("criteria_met", [])) | criteria.derive(inc, signals.get(eid, {}))
        inc["criteria_met"] = sorted(met)
        if not inc.get("severity_override_reason"):
            inc["severity"] = scoring.severity(inc)
        if inc["id"][:7] != inc["date_disclosed"][:7]:
            others = {old for old, current in old_ids.items() if current != eid}  # it may move back
            new_id = make_id(inc["date_disclosed"], inc["title"], (set(entries) - {eid}) | others)
            merge_log.write("rename", eid, to=new_id)
            out.renamed[eid] = new_id
            inc["id"] = new_id
            entries[new_id] = entries.pop(eid)
    out.created = [out.renamed.get(i, i) for i in out.created]
    created = set(out.created)
    out.updated = sorted(out.renamed.get(i, i) for i in touched if out.renamed.get(i, i) not in created)
    for eid in sorted(created | set(out.updated)):
        errs = validate.validate_incident(entries[eid], now=now)
        if errs:
            out.errors[eid] = errs
    return entries, out


def fold_seed(out: Outcome, entries: dict, created: list[str], updated: list[str], now: datetime) -> None:
    """Count landmark seed imports in the outcome and validate them."""
    created = [out.renamed.get(i, i) for i in created]
    out.created = created + [i for i in out.created if i not in created]
    out.updated = sorted((set(out.updated) | {out.renamed.get(i, i) for i in updated}) - set(out.created))
    if created or updated:
        out.per_source["seed"]["created"] += len(created)
        out.per_source["seed"]["updated"] += len(updated)
    for eid in set(created) | {out.renamed.get(i, i) for i in updated}:
        if eid not in out.errors:
            errs = validate.validate_incident(entries[eid], now=now)
            if errs:
                out.errors[eid] = errs


def rewrite_summaries(
    records: list[Record], entries: dict, out: Outcome, now: datetime, summariser
) -> dict[str, int]:
    """Optionally replace the template summary of new entries. Off unless ENABLE_LLM_SUMMARY=true.

    Only entries created in this run and backed by source text are touched. A rewritten entry
    must still validate; otherwise the template summary is put back.
    """
    created = set(out.created)
    for rec in records:
        inc = rec.incident
        eid = inc.get("id")
        if not rec.article or eid not in created or entries.get(eid) is not inc or eid in out.errors:
            continue
        before = inc["impact_summary"]
        summariser(inc, rec.article)
        if inc["impact_summary"] != before and validate.validate_incident(inc, now=now):
            inc["impact_summary"] = before
            summariser.outcomes["failed validation"] = summariser.outcomes.get("failed validation", 0) + 1
    return dict(summariser.outcomes)


def pending_snapshot(c: Candidate) -> dict:
    """What a held news report keeps between runs: no article text, no summary of it."""
    return {
        "source": c.source,
        "tier": c.tier,
        "kind": c.kind,
        "url": c.url,
        "source_title": c.source_title,
        "title": c.title,
        "date_disclosed": c.date_disclosed.isoformat(),
        "summary": c.summary,
        "victims": c.victims,
        "incident_types": c.incident_types,
        "cves": c.cves,
        "records_affected": c.records_affected,
        "status": c.status,
        "role": c.role,
        "key": c.key,
        "signals": {k: c.signals[k] for k in PENDING_SIGNALS if k in c.signals},
    }


def load_pending(path: Path, now: datetime, skip_urls: set[str]) -> list[Candidate]:
    """Held news reports from earlier runs that are recent enough and not already used."""
    if not path.exists():
        return []
    oldest = (now - timedelta(days=NEWS_MEMORY_DAYS)).date()
    out = []
    for row in store.read_json(path).get("items", [])[:MAX_NEWS_PENDING]:
        try:
            when = date.fromisoformat(row["date_disclosed"])
            if when < oldest or row["url"] in skip_urls or row.get("kind") != "news":
                continue
            signals = dict(row.get("signals") or {})
            signals["match_text"] = signals.get("headline") or row["title"]
            signals["official_url"] = safe_url(signals.get("official_url"))  # the block list may have grown
            signals.setdefault("incident", bool(INCIDENT.search(signals["match_text"])))
            # name detection may have improved since the report was held
            victims = list(row.get("victims") or []) or [
                {"name": n, "sector": "other", "country_iso2": None}
                for n in victims_from_headline(signals.get("headline") or "")
            ]
            out.append(
                Candidate(
                    source=row["source"],
                    tier=3,
                    kind="news",
                    url=row["url"],
                    source_title=row.get("source_title"),
                    title=row["title"],
                    date_disclosed=when,
                    summary=row["summary"],
                    victims=victims,
                    incident_types=list(row.get("incident_types") or []),
                    cves=list(row.get("cves") or []),
                    records_affected=row.get("records_affected"),
                    status="alleged",
                    role=row.get("role") or "discovery",
                    signals=signals,
                    key=row.get("key"),
                )
            )
        except (KeyError, TypeError, ValueError):
            log.warning("skipping a malformed entry in %s", path.name)
    return out


def held_news(cands: list[Candidate], records: list[Record], now: datetime) -> dict:
    oldest = (now - timedelta(days=NEWS_MEMORY_DAYS)).date()
    keep = [
        pending_snapshot(c)
        for c, r in zip(cands, records, strict=True)
        if r.held and c.kind == "news" and c.date_disclosed >= oldest and not c.signals.get("lead_only")
    ]
    keep = list({row["url"]: row for row in keep}.values())
    keep.sort(key=lambda row: (row["date_disclosed"], row["url"]), reverse=True)
    return {"kept_days": NEWS_MEMORY_DAYS, "items": keep[:MAX_NEWS_PENDING]}


def build_records(
    run: RunOutput, now: datetime, taken: set[str], cands: list[Candidate] | None = None
) -> list[Record]:
    _, configs = load_registry()
    titles = {c.name: c.title for c in configs}
    cands = run.candidates if cands is None else cands
    records = [to_record(c, now, taken, titles) for c in cands]
    enrich.apply_cve_metrics(records, run.enrichment("nvd"), run.enrichment("epss"))
    enrich.apply_osv(records, run.enrichment("osv"))
    enrich.match_actors(records, run.enrichment("mitre_attack"))
    return records


def tier1_all_failed(run: RunOutput) -> bool:
    tier1 = [r for r in run.results.values() if r.tier == 1 and r.status in {"ok", "failed"}]
    return bool(tier1) and all(r.status == "failed" for r in tier1)


def commit_message(out: Outcome, run: RunOutput) -> str:
    active = [r for r in run.results.values() if r.status in {"ok", "failed"}]
    ok = sum(r.status == "ok" for r in active)
    return f"data: +{len(out.created)} new, {len(out.updated)} updated (sources ok {ok}/{len(active)})"


def report(out: Outcome, run: RunOutput, now: datetime, since: date) -> dict:
    return {
        "generated_at": iso(now),
        "lookback_since": since.isoformat(),
        "commit_message": commit_message(out, run),
        "created": out.created,
        "updated": out.updated,
        "renamed": out.renamed,
        "updated_fields": {k: sorted(v) for k, v in sorted(out.changed_fields.items()) if k in out.updated},
        "per_source": {k: dict(v) for k, v in sorted(out.per_source.items())},
        "excluded_reasons": dict(out.excluded_reasons),
        "excluded_examples_capped_at": MAX_EXCLUDED_EXAMPLES,
        "excluded": out.excluded,
        "late_follow_ups": out.late_follow_ups[:100],
        "validation_errors": out.errors,
    }


def health(run: RunOutput, now: datetime, previous: dict | None = None, partial: bool = False) -> dict:
    """This run's result per source, with how long each has been failing.

    A source that is skipped (a missing key) is as blind as one that fails, so both count.
    `partial` (--only) keeps the rows of the sources that did not run.
    """
    before = {r["source"]: r for r in (previous or {}).get("sources", [])}
    rows = run.health()
    for r in rows:
        old = before.get(r["source"], {})
        if r["status"] == "ok":
            r["consecutive_failures"], r["last_ok"] = 0, iso(now)
        elif r["status"] in {"failed", "skipped"}:
            r["consecutive_failures"] = old.get("consecutive_failures", 0) + 1
            r["last_ok"] = old.get("last_ok")
        elif r["status"] == "by-hand":  # not contacted: neither a failure nor a success
            r["consecutive_failures"], r["last_ok"] = 0, old.get("last_ok")
    if partial:
        ran = {r["source"] for r in rows}
        rows += [r for name, r in before.items() if name not in ran]
    rows = sorted(rows, key=lambda r: (r["tier"], r["source"]))
    return {"generated_at": iso(now), "summary": dict(Counter(r["status"] for r in rows)), "sources": rows}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lookback-months", type=int, default=DEFAULT_LOOKBACK_MONTHS)
    ap.add_argument("--only", help="comma-separated source names")
    ap.add_argument(
        "--saved",
        type=Path,
        action="append",
        metavar="FILE",
        help="read this copy, saved from a browser, instead of the site (needs --only with one source)",
    )
    ap.add_argument("--backfill", action="store_true", help="also read archives beyond the RSS feeds")
    ap.add_argument("--dry-run", action="store_true", help="collect and report, write nothing")
    ap.add_argument("--data", type=Path, default=store.DATA)
    ap.add_argument("--report", type=Path, help="with --dry-run, write the run report here")
    ap.add_argument("--no-render", action="store_true", help="skip INCIDENTS.md, incidents.json and feed.xml")
    args = ap.parse_args(argv)
    only = set(args.only.split(",")) if args.only else None
    if args.saved and len(only or ()) != 1:
        ap.error("--saved needs --only with one source")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    started = time.monotonic()
    now = datetime.now(UTC).replace(microsecond=0)
    since = months_before(now, args.lookback_months)

    def earlier(name: str) -> dict | None:
        path = args.data / name
        return store.read_json(path) if path.exists() else None

    previous_health = earlier("source_health.json")
    incidents_dir = args.data / "incidents"
    existing = store.load_all(incidents_dir)
    known_urls = {s["url"] for inc in existing.values() for s in inc["sources"]}

    run = run_collectors(
        since=since,
        now=now,
        only=only,
        context={
            "named": only,
            "saved": args.saved,
            "backfill": args.backfill,
            "known_urls": known_urls,
            "extra_cves": seed.seed_cves(),
            "last_ok": metrics.last_worked(previous_health),
            "tracker_sites": validate.tracker_sites(),
        },
    )
    if tier1_all_failed(run):
        print("every Tier 1 source failed; nothing written", file=sys.stderr)
        return 2

    merge_log = MergeLog(args.data / "merge_log.jsonl", now)
    seed_created, seed_updated = seed.apply(existing, now, run.enrichment("epss"), merge_log=merge_log)
    fresh = run.candidates
    rejected = [row for r in run.results.values() for row in r.rejected]
    second_look = None
    if triage.enabled():
        outlets = {c.name: c.title for c in load_registry()[1]}
        found, second_look = triage.rescue(rejected, outlets)
        fresh += found
    carried = load_pending(args.data / NEWS_PENDING, now, known_urls | {c.url for c in fresh})
    cands = fresh + carried
    records = build_records(run, now, set(existing), cands)
    old_ids = moved.load(args.data / moved.MOVED)
    entries, out = process(existing, records, now, merge_log, old_ids)
    pending = held_news(cands, records, now)
    fold_seed(out, entries, seed_created, seed_updated, now)
    llm = {}
    if llm_summary.enabled() and not args.dry_run:
        llm = rewrite_summaries(records, entries, out, now, llm_summary.Summariser())
    rep = report(out, run, now, since)
    rep["news_pending"] = {"carried_in": len(carried), "kept": len(pending["items"])}
    listed_before = earlier(review.REVIEW_LIST)
    listed = review.update(
        listed_before,
        cands,
        entries,
        now,
        review.load_decisions(args.data / review.DECISIONS),
        dropped=rejected,
    )
    rep["review_list"] = [i["id"] for i in listed["items"]]
    old_leads = {i["id"] for i in (listed_before or {}).get("items", [])}
    rep["new_leads"] = [i for i in rep["review_list"] if i not in old_leads]
    in_use = {r["url"] for i in listed["items"] for r in i["reports"]}
    in_use |= {s["url"] for inc in entries.values() for s in inc["sources"]}
    log_before = earlier(rejections.REJECTED)
    turned_away = rejections.update(log_before, rejected + out.rejected, now, in_use)
    logged_before = {r["url"] for r in (log_before or {}).get("items", [])}
    history = earlier(metrics.HISTORY)
    rep["metrics"] = metrics.build(
        run,
        now=now,
        duration=time.monotonic() - started,
        previous_run=gate.last_run(args.data / ".last_run"),
        history=history,
        created=len(out.created),
        updated=len(out.updated),
        attached=sum(c["merged"] for c in out.per_source.values()),
        duplicates=sum(c["duplicates"] for c in out.per_source.values()),
        leads_listed=len(rep["review_list"]),
        new_leads=len(rep["new_leads"]),
        rejected=[r for r in turned_away["items"] if r["url"] not in logged_before],
        triage=second_look,
        partial_selection=bool(args.only),
    )
    if llm:
        rep["llm_summary"] = llm

    if out.errors:
        for eid, errs in out.errors.items():
            for e in errs:
                print(f"{eid}: {e}", file=sys.stderr)
        print("validation failed; nothing written", file=sys.stderr)
        return 3

    if args.dry_run:
        print(rep["commit_message"], "(dry run, nothing written)")
        print(f"excluded: {rep['excluded_reasons']}")
        print(f"for editors to check: {', '.join(rep['review_list']) or 'nothing'}")
        print(metrics.summary(rep["metrics"]))
        for src, counts in rep["per_source"].items():
            print(f"  {src:18} {dict(counts)}")
        enriched = {n: r.items_seen for n, r in run.results.items() if r.enrichment is not None}
        print(f"enrichment items: {enriched}")
        if args.report:
            store.write_json(args.report, rep)
        return 0

    for old in out.renamed:
        store.remove(old, incidents_dir)
    for eid in set(out.created) | set(out.updated):
        store.write(entries[eid], incidents_dir)
    moved.write(args.data / moved.MOVED, moved.update(old_ids, out.renamed, entries))
    merge_log.flush()
    store.write_json(
        args.data / "source_health.json", health(run, now, previous_health, partial=bool(args.only))
    )
    store.write_json(args.data / metrics.HISTORY, metrics.append(history, rep["metrics"]))
    store.write_json(args.data / rejections.REJECTED, turned_away)
    store.write_json(args.data / "run_report.json", rep)
    store.write_json(args.data / NEWS_PENDING, pending)
    store.write_json(args.data / review.REVIEW_LIST, listed)
    if not only:  # reading one source by hand must not make the gate skip the next full run
        (args.data / ".last_run").write_text(iso(now) + "\n")
    print(rep["commit_message"])
    metrics.publish(rep["metrics"])
    root = args.data.parent
    if not args.no_render and (root / store.LEDGER_CONFIG).exists():
        from . import render

        render.main(["--root", str(root)])
    return 0


if __name__ == "__main__":
    sys.exit(main())
