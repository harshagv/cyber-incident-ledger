# Architecture

```mermaid
flowchart LR
  subgraph S[Sources: config/sources.yaml]
    T1[Tier 1<br/>CISA KEV, NVD, GitHub Advisories, OSV, EPSS,<br/>CISA / ACSC / NCSC-UK / CERT-EU / ENISA / JPCERT,<br/>MITRE ATT&CK]
    T2[Tier 2<br/>HIBP, SEC EDGAR, HHS OCR, VCDB,<br/>Maine AG*, OAIC*, ransomware.live*]
    T3[Tier 3<br/>news RSS]
  end
  S --> C[collectors/<br/>fetch → format check → parse]
  C --> E[pipeline/enrich.py<br/>CVSS · EPSS · OSV aliases · ATT&CK actors]
  E --> N[pipeline/normalise.py<br/>schema-shaped records]
  N --> D[pipeline/dedupe.py<br/>match · merge · merge_log.jsonl]
  D --> K[pipeline/criteria.py + scoring.py<br/>C1–C10 · severity]
  K --> V[pipeline/validate.py<br/>JSON Schema + cross-field rules]
  V -->|ok| W[data/incidents/YYYY/*.yaml<br/>source_health.json · run_report.json]
  V -->|errors| X[abort: nothing written]
  W --> R[render: INCIDENTS.md · incidents.json · feed.xml]
  R --> G[commit as github-actions bot]
  G --> P[deploy-pages: Astro + Pagefind → GitHub Pages]
```

\* disabled in `config/sources.yaml`, with the reason recorded there.

## Collectors

Every source has one module in `collectors/` with a `SourceCollector` class. The base class in `collectors/base.py` handles:

- **HTTP**: descriptive User-Agent, connect and read timeouts, a per-source rate limit, up to three retries with exponential backoff on 429/5xx and network errors (honouring `Retry-After`), and a hard response-size cap enforced while streaming.
- **Format checks**: JSON must parse; XML is parsed with `defusedxml` (entity expansion and external entities are refused) and its root element must match the expected format (`rss`, `rdf`, `feed`, `urlset`).
- **Text hygiene**: every string is reduced to plain text (tags stripped, entities decoded, control characters and angle brackets removed); every URL must be http(s) and not on the leak-site / paste-site blocklist.

A collector returns `Candidate` objects (possible incidents) or, for enrichers, a lookup table. The runner (`collectors/runner.py`) runs collectors concurrently in two phases: first everything that needs no input, then EPSS and OSV, which need the CVE and advisory ids found in phase one. A failing collector is reported in `data/source_health.json` and the run continues.

Candidates carry a **role**:

| Role | Can create an entry? | Used by |
|------|----------------------|---------|
| `primary` | yes, if it meets a criterion | KEV, GitHub Advisories, government feeds (active campaigns), HIBP, SEC, HHS |
| `corroboration` | no; adds a source to a matching entry | VCDB, ENISA, government items that only mention CVEs, ransomware.live |
| `discovery` | never; adds a link to a matching entry, or becomes a lead on the [review list](#review-list) | news RSS |

Article text and feed descriptions are read in memory for signals (CVE ids, record counts, outage words, nation-state wording) and then discarded. Summaries are generated from templates.

### Review list

News never creates an entry. `pipeline/review.py` keeps `data/review_list.json`: leads from the news for an editor to check against an official source. A report is listed when it describes an incident and at least one of these holds:

| Reason | Criterion to check |
|--------|--------------------|
| It puts the number affected at one million or more (listed even if the organisation's name was not recognised) | C1 |
| It describes a supply-chain compromise | C4 |
| It describes ransomware or a wiper that disrupted services | C5 |
| It mentions a regulator, a stock exchange or a market announcement | C7 |
| The outlet's `region` in `config/sources.yaml` has no official source we may read automatically (Australia: the ASX terms of use forbid robots, and the OAIC names no organisations) | C7 |
| The organisation looks like a government body | C10 |

**Origins.** `origin_of()` in `collectors/signals.py` reads the headline and feed summary for what a report relies on: the organisation's own statement, an attacker's claim, another outlet's reporting, or not stated. Reports with the same basis count as one origin, so `separate_origins` is an upper limit. It only sets the order: unchecked leads first, then those where the organisation has spoken, then by origins and date. `figures_differ` marks leads where outlets give different numbers.

**Decisions.** `python -m pipeline.review` prints the list, and `python -m pipeline.review decide <id> <decision> --reason "..."` records what an editor found in `data/review_decisions.yaml`:

| Decision | Effect |
|----------|--------|
| `added` | Needs the entry and an official source that the entry cites. The lead leaves the list. |
| `rejected` | The lead leaves the list. It returns if a later report suggests a criterion that was not considered, or is dated more than 30 days after the check. |
| `waiting` | Checked, no official source yet. The lead stays, below the unchecked ones. |

A lead also leaves when an entry for the organisation exists, or 60 days after its last report. The file holds links and derived facts only.

Two options in `config/sources.yaml` control what is read from an outlet: `general_news: true` reads only its reports about incidents, and `store_headline: false` keeps the link and derived facts but never the headline, for publishers whose terms do not allow reuse.

## Deduplication

`pipeline/dedupe.py` treats two records as the same incident when any rule matches, checked in this order:

| Rule | Condition |
|------|-----------|
| Same source item | The new record's main URL is already attached to exactly one entry. Makes re-runs idempotent. |
| Shared CVE | At least one CVE in common and disclosure dates within 30 days (or the record's own wider window). |
| Same victim | A normalised victim name matches: an exact match on a name variant (for example the brand in `Helpfeel Inc. (Gyazo)`, or either side of `d/b/a`), or a rapidfuzz `token_sort_ratio` ≥ **90**. The records must also share an incident type (or one is `other`) and be disclosed within **±7 days**. A news report may follow an entry by up to **30 days** (the closest entry wins, and `late_follow_ups` in the run report lists each one past 7 days). SEC 8-K/A amendments and VCDB records use a 400-day window. |
| Same title | Normalised titles (stop words removed) with `token_sort_ratio` ≥ **90**, within ±7 days, and victim names that do not contradict each other (similarity ≥ 70 when both sides name victims). |

Victim names are normalised by folding to ASCII and lower case, removing punctuation and dropping legal suffixes (`Inc`, `Ltd`, `LLC`, `plc`, `GmbH`, `Holdings` …). Placeholder names such as "Multiple organisations" never match.

**Merging** adds new sources (at most 30 per entry, at most 5 of them news), keeps the earliest disclosure date (except for curated landmark entries), fills empty fields, unions CVEs, victims, products, actors and types, and upgrades `alleged → confirmed` when a confirming record arrives. It never downgrades and never changes a `disputed` entry. News adds links only: it never sets a figure or a date, and its wording never earns an entry a criterion. When the disclosure date moves to another month the entry id is renamed to match. Every create, merge, upgrade and rename is appended to `data/merge_log.jsonl`.

### Dataset checks before publication

The pipeline's merge rules decide what happens to new records. `python -m pipeline.validate` then checks the whole dataset, and CI and the update workflow refuse to publish if it reports anything:

- every entry against the JSON schema, plus rules the schema cannot express: the id matches the disclosure month, no future dates, `date_occurred` is not after `date_disclosed`, `first_seen` is not after `last_updated`, sources are unique, use safe URLs and are not third-party trackers (`config/tracker_sites.yaml`), at least one source is official (not news or a leak-site tracker), the severity matches the computed score, and the criteria are consistent;
- no two files share an id;
- every decision in `data/review_decisions.yaml` is complete, and an `added` one names a real entry that cites its official source;
- **possible duplicates across files**: the same normalised title and date; the same set of CVEs and an overlapping incident type within 30 days; or a matching victim name variant and an overlapping incident type within 30 days.

When a flagged pair really is two incidents (for example, a second, separate breach at the same company), add it to `data/distinct_incidents.yaml` with the reason, and the check stops reporting it. Entries that share a CVE but are years apart, such as a worm and a later KEV listing of the flaw it used, are not flagged.

`python -m pipeline.render --check` renders `INCIDENTS.md`, `data/incidents.json` and `feed.xml` in memory and exits 1 if any file on disk differs, so a hand edit to a generated file fails CI. The tests also check that the ledger and the JSON are in chronological order and that every relative link and `#anchor` in the documentation resolves.

## Landmark seed

`data/seed/landmarks.yaml` holds the hand-curated C8 entries. Each run imports it first (`pipeline/seed.py`; `python -m pipeline.seed` imports seed edits on their own, without collecting): the seed's curated fields win over stored values, while sources and EPSS scores that collectors added are kept. Severity and criteria are computed, never curated. The seed's CVEs are passed to the EPSS collector so their scores stay current.

## Ordering

Primary records are processed by tier, then oldest first. A primary record that meets no criterion on its own is held back and retried after all primaries have been processed, because a later record can link it to an entry (for example a CERT advisory that lists two KEV CVEs). This keeps a re-run over the same data from finding anything new.

## Abort rules

`pipeline/run.py` writes nothing and exits non-zero when:

- every Tier 1 source that ran has failed (exit 2), or
- any created or updated entry fails validation (exit 3).

## Failing sources

A source that stops working leaves a blind spot without breaking the run. `data/source_health.json` counts how many runs in a row each source has failed or been skipped. After each run, the workflow's `alert` job (`pipeline/health_alert.py`) opens or updates one GitHub issue, labelled `source-failing`, when a Tier 1 or Tier 2 source reaches three in a row (about six days), and closes it when they all recover.

## Outputs of a run

| File | Content |
|------|---------|
| `data/incidents/YYYY/<id>.yaml` | one file per incident |
| `data/merge_log.jsonl` | append-only log of creates, merges, upgrades, renames |
| `data/source_health.json` | per-source status, error, item counts, bytes and timing, plus how many runs in a row each has failed and when it last worked |
| `data/run_report.json` | created and updated ids, per-source counts, exclusions with reasons, news that joined an entry late, the leads to check, and the commit message |
| `data/news_pending.json` | news reports that match no entry yet, kept for 14 days so they can attach if an official source creates one; link and derived facts only |
| `data/review_list.json` | leads an editor should check against an official source (see [Review list](#review-list)) |
| `data/.last_run` | UTC timestamp of the last successful run (read by the 2-day gate) |

After a successful run, `pipeline/render.py` regenerates the published files from the dataset. It runs automatically at the end of `python -m pipeline.run` (skip it with `--no-render`) and can be run alone with `python -m pipeline.render`. Settings live in `config/ledger.yaml`.

| File | Content |
|------|---------|
| `INCIDENTS.md` | header with counts and the last-updated time in UTC and Australia/Sydney, the latest additions, a linked table of contents and the chronological ledger. Sort order is `incidents_md.sort` (`asc` or `desc`). Past `incidents_md.split_bytes` (about 1 MB) the ledger moves to `ledger/YYYY.md` and `INCIDENTS.md` keeps the index and latest additions |
| `data/incidents.json` | every incident in one file, oldest first, with the licence |
| `feed.xml` | Atom feed of the newest additions (`feed.limit`) |

Rendering depends only on the dataset, `data/run_report.json` and `data/.last_run`, so an unchanged dataset renders byte-identical files and produces no commit. Every string from a source is escaped before it reaches Markdown, and only `http` and `https` links are written.

## Optional LLM summary

Off by default. With the repository variable `ENABLE_LLM_SUMMARY=true` and the secret
`ANTHROPIC_API_KEY`, `pipeline/llm_summary.py` may rewrite the template summary of entries
**created in that run** from a government advisory's text (news items are never sent, so the
"not yet confirmed" wording on alleged entries stays). The workflow then installs
`requirements-llm.txt`, which adds the Anthropic SDK to the same hash-locked set.

- The advisory text is untrusted. It is cut to 12,000 characters and wrapped in a delimiter tag
  with a random name the text cannot guess or close, and the system prompt says it is data.
- The request is one Messages API call with no tools, so the model cannot fetch or act. Output
  must match a JSON schema (`{"summary": string}`); a refusal or truncated reply is discarded.
- The summary is rejected if it is over 50 words or 400 characters, contains markup or control
  characters, contains a URL that is not one of the entry's sources, or shares a run of ten
  words with the advisory. The entry must still validate afterwards.
- On any failure the deterministic template summary stays. At most 25 calls are made per run,
  and `run_report.json` records the outcome counts under `llm_summary`.

## Website

`site/` is an Astro site with static output and no server code. `npm run build` copies the rendered files into `site/public/`, builds one page per incident plus the timeline, explorer, stats, search and about pages, indexes the incident pages with Pagefind, and finally runs `scripts/check-dist.mjs`, which fails the build if any page has an inline script or style, a style attribute, an off-site resource or no Content Security Policy. Page text from the dataset is always inserted as text, never as HTML. The about page renders `docs/INCLUSION_CRITERIA.md` at build time, and `/response/` renders every file in `docs/incident-response/` (the Markdown stays the only copy). `src/lib/docs-plugin.mjs` rewrites links between guide files to their site pages, and the templates are copied into `public/response/templates/` so each template page offers a Markdown download. Each incident page links to the playbook for its incident type. The build check also follows every internal link and `#anchor` on every page and fails if any target is missing.
