# Cyber Incident Ledger

[![CI](https://github.com/harshagv/cyber-incident-ledger/actions/workflows/ci.yml/badge.svg)](https://github.com/harshagv/cyber-incident-ledger/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/harshagv/cyber-incident-ledger/badge)](https://scorecard.dev/viewer/?uri=github.com/harshagv/cyber-incident-ledger)

An open, sourced record of major cybersecurity incidents, from the Morris Worm in 1988 to last
week's government advisories. Every entry meets a published inclusion criterion and links to the
sources that support it. The data is open (CC BY 4.0) and updates itself from official feeds.

- **Website:** <https://cyber-incident-ledger.harshagv.me>: timeline, search, filters and charts
- **Read it on GitHub:** [INCIDENTS.md](INCIDENTS.md), oldest first
- **Subscribe:** [feed.xml](feed.xml) (Atom, newest 50 entries)

## What is in the repository

| Path | What it is |
|------|------------|
| `data/incidents/YYYY/*.yaml` | **The dataset.** One file per incident, validated against [`schema/incident.schema.json`](schema/incident.schema.json). |
| `data/incidents.json` | All entries in one JSON file, with licence information. Generated. |
| `INCIDENTS.md`, `feed.xml` | Human-readable ledger and Atom feed. Generated. |
| `data/seed/landmarks.yaml` | Hand-curated landmark incidents (criterion C8). |
| `data/moved_incidents.json` | The old address of every entry that moved to another month. The site forwards each one to the current page. |
| `data/merge_log.jsonl` | Every create, merge, upgrade and correction the pipeline made, and why. |
| `data/run_report.json`, `data/source_health.json` | What the last run found, and the state of each source. |
| `data/news_pending.json` | News reports that match no entry yet, held for up to 14 days in case an official source creates one (link and derived facts only, never article text). |
| `data/review_list.json` | Leads from the news for an editor to check against an official source. Unverified, not findings ([how it works](docs/ARCHITECTURE.md#review-list)). |
| `data/rejected_leads.json` | Every report about an incident that did not become a lead in the last 14 days, and why. |
| `data/run_history.json` | What each of the last 90 runs read, found, turned away and could not reach. |
| `data/review_decisions.yaml` | What an editor found for each lead: added, rejected or waiting, with the date and reason. |
| `config/sources.yaml` | Every source: tier, terms of use, rate limit, and whether it is enabled. Described in [docs/SOURCES.md](docs/SOURCES.md). |
| `config/tracker_sites.yaml` | Third-party incident trackers, which validation refuses as sources. |
| `config/ledger.yaml` | Output settings: site address, sort order, and limits for `INCIDENTS.md` and the feed. |
| `collectors/`, `pipeline/` | The Python pipeline that collects, deduplicates, scores, validates and renders. |
| `data/distinct_incidents.yaml` | Pairs of entries a maintainer has checked and confirmed are separate incidents, so the duplicate check stops flagging them. |
| `docs/incident-response/` | An incident response guide: policy, roles, severity, lifecycle, evidence, communications, playbooks (including AI-driven intrusions), post-incident review, checklists and templates. Published on the site at [/response/](https://cyber-incident-ledger.harshagv.me/response/). |
| `site/` | The Astro and Pagefind static site. |

Each entry has a headline, the dates it occurred and was disclosed, victims (organisations only),
incident types, threat actors with the source of each attribution, CVEs with CVSS, KEV and EPSS
data, records affected, a severity, a status, the criteria it meets, and its sources. Summaries are
at most 50 words, written for this project; no article text is copied.

## Methodology

The full rulebook is [docs/INCLUSION_CRITERIA.md](docs/INCLUSION_CRITERIA.md). In short:

**An incident gets in if it meets at least one criterion:**

| | Criterion |
|---|---|
| C1 | A data breach affecting at least 1,000,000 people or records |
| C2 | A CISA KEV vulnerability with CVSS ≥ 9.0 in a widely deployed product |
| C3 | A government advisory (CISA, ACSC, NCSC-UK, CERT-EU, ENISA, JPCERT) about an active campaign or compromise |
| C4 | A supply-chain compromise |
| C5 | Ransomware, wiper or destructive attack causing a public outage at critical infrastructure, healthcare, government or a large enterprise |
| C6 | A nation-state espionage campaign attributed by a government or a major vendor's threat-intelligence team |
| C7 | A material incident disclosed to a regulator (for example an SEC 8-K Item 1.05 filing) |
| C8 | A landmark historical incident, curated by hand |
| C9 | A theft of funds or crypto-assets worth at least US$100 million |
| C10 | A confirmed compromise of a national government body |

**Sources are tiered.** Tier 1 is government agencies, national CERTs and official vulnerability
data. Tier 2 is regulator filings, court records, the victim's or vendor's own statements, vendor
threat research and curated breach datasets. Tier 3 is news.

**News finds incidents; it never proves them.** Every entry needs at least one source that is not
news or a leak-site tracker. However many outlets carry a story, it only becomes a lead on the
[review list](docs/ARCHITECTURE.md#review-list), where an editor looks for the official source.
News never supplies a figure, a date or a criterion. Other incident trackers are used by hand to
see what the ledger missed, and are refused as sources.

**Status follows the evidence.** An entry is `confirmed` only with a Tier 1 or Tier 2 source or the
victim's own statement. `alleged` is for unverified breach-dataset records; the pipeline upgrades
one when a stronger source arrives, and logs why. `disputed` is set only by an editor.

**Severity is computed**, not judged: a deterministic score from scale, impact, exploitation and
attribution maps to `notable`, `high` or `critical`. An editor can override it only by writing a
reason.

**What is never included:** names of private individuals; links to leaked data, leak sites, paste
sites or dumps; paywalled content; vulnerabilities with no evidence of exploitation.

### How it updates

1. A scheduled workflow ([`update-incidents.yml`](.github/workflows/update-incidents.yml)) runs
   every day at 11:59 PM Sydney time. GitHub may start it late, so each run reads feeds back to the
   last one that worked. It skips only if the last run (`data/.last_run`) was less than 12 hours
   ago; a manual run with `force: true` ignores that.
2. Collectors fetch each enabled source politely: a descriptive User-Agent, published rate limits,
   timeouts and response-size caps. Fetched content is untrusted, parsed strictly and validated.
3. Candidates are enriched (CVSS, EPSS, OSV aliases, ATT&CK groups), deduplicated against existing
   entries, checked against the criteria, scored and validated against the schema. If every Tier 1
   source fails or any entry is invalid, nothing is written.
4. Finding an incident and proving it are separate steps. News reports, and a worldwide news search,
   only supply leads. Each one is listed for an editor or logged with the reason it was turned away.
   A finished run is not taken as proof that discovery worked: its summary page and
   `data/run_history.json` show what was read, what failed and whether the counts look low.
5. The bot commits the changes as `data: +N new, M updated (sources ok X/Y)`. Every run commits,
   because the run marker changes.
6. When it pushed a commit, the same workflow calls
   [`deploy-pages.yml`](.github/workflows/deploy-pages.yml), which rebuilds the site. (Pushes made
   by the workflow's own token do not trigger other workflows, so the call is explicit.)

The architecture is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Incident response guide

The ledger records what happened to other organisations. [docs/incident-response/](docs/incident-response/README.md)
is a practical, vendor-neutral guide for when it happens to yours, aligned with NIST SP 800-61 Rev. 3:

- [policy](docs/incident-response/policy.md), [roles](docs/incident-response/roles.md) and
  [classification and severity](docs/incident-response/classification.md) (SEV1 to SEV4);
- the [response lifecycle](docs/incident-response/lifecycle.md) from report and triage through
  containment, eradication and recovery to closure;
- [evidence handling](docs/incident-response/evidence.md) and
  [communication and escalation](docs/incident-response/communications.md), including notification deadlines;
- [playbooks](docs/incident-response/playbooks.md) for each common incident type, with ledger entries as examples,
  and one for [AI-driven intrusions](docs/incident-response/agentic-intrusions.md) across web, mobile, cloud and other platforms;
- [post-incident review](docs/incident-response/post-incident-review.md), a
  [readiness checklist](docs/incident-response/preparation-checklist.md),
  [templates](docs/incident-response/templates/incident-record.md) and a
  [worked example](docs/incident-response/examples/example-incident-record.md).

The same files are published on the site at
[/response/](https://cyber-incident-ledger.harshagv.me/response/), and every incident page links to
the playbook for its type.

## Running locally

Python 3.12 and Node 24.

```bash
python3.12 -m venv .venv
.venv/bin/pip install --require-hashes --no-deps -r requirements-dev.txt
.venv/bin/pip install --no-deps -e .
```

| Command | What it does |
|---------|--------------|
| `.venv/bin/python -m pytest -q` | Tests. They run offline against recorded fixtures. |
| `.venv/bin/python -m pipeline.validate` | Validate every entry against the schema and the rules. |
| `.venv/bin/python -m pipeline.run --dry-run` | Collect from live sources and report, without writing. |
| `.venv/bin/python -m pipeline.run --only cisa_advisories` | Read one source that refuses the daily run ([when and how](docs/SOURCES.md#sources-read-by-hand)). |
| `.venv/bin/python -m pipeline.run` | A full update. Set `SEC_USER_AGENT` (and optionally `NVD_API_KEY`, `GITHUB_TOKEN`) first. |
| `.venv/bin/python -m pipeline.review` | Show the leads to check. Record the result with `decide <id> added\|rejected\|waiting --reason "..."`. |
| `.venv/bin/python -m pipeline.seed` | Import edits to `data/seed/landmarks.yaml` without collecting. |
| `.venv/bin/python -m pipeline.render` | Regenerate `INCIDENTS.md`, `data/incidents.json` and `feed.xml`. |
| `.venv/bin/python -m tools.sources_doc` | Regenerate `docs/SOURCES.md` from `config/sources.yaml`. |

The site:

```bash
cd site
npm ci --ignore-scripts
npm run dev
```

`npm run build` writes the static site, with its search index, to `site/dist`.

## Adding a source

Read [docs/SOURCES.md](docs/SOURCES.md#adding-a-source) first. In short: check the source's terms
of use and robots.txt and stop if they do not allow this use; add it to `config/sources.yaml` with its tier,
rate limit and terms link; write a collector that stores only headlines, dates and links; record a
fixture and add tests; regenerate `docs/SOURCES.md`; open a pull request. News sources are always
Tier 3 and can only supply leads.

## Correcting an entry

Found a mistake, a dead link or a missing source? Corrections are welcome as pull requests.

1. Find the entry's file under `data/incidents/YYYY/`. Each entry's page on the website links to
   it ("View the data"), and "Suggest a correction" opens GitHub's editor on it.
2. Edit the YAML. **Every changed fact needs a source**: add it to `sources` with its `url`,
   `title`, `publisher`, `tier`, `kind` and `retrieved_at`. Keep the summary at most 50 words, in
   your own words.
   If you change the month in `date_disclosed`, the `id` and the file name must change with it. Add
   the old id and the new one to `data/moved_incidents.json`, so that links to the entry still work.
3. Run `python -m pipeline.validate` and `python -m pipeline.render`, and commit the regenerated
   files with your change. CI checks that they match.
4. Open a pull request saying what was wrong and how the new source shows it.

Later runs keep edited facts: a merge adds sources, fills empty fields and extends lists, but
does not rewrite a title, summary or existing value (it can only move a disclosure date earlier or
raise a record count from a Tier 1 or Tier 2 source). Some changes are for maintainers only:

- **Disputes.** If the named victim has publicly denied an incident, add the denial as a source and
  set `status: disputed`.
- **Severity.** It is computed. To override it, also write `severity_override_reason`.
- **Removals.** If an entry does not meet any criterion, or names a private individual, open an
  issue or pull request saying which rule it breaks.

You can also [open an issue](https://github.com/harshagv/cyber-incident-ledger/issues/new/choose)
if you would rather not edit YAML.

## Maintainer setup

These steps are needed once, on GitHub.

**Secrets and variables** (Settings → Secrets and variables → Actions):

| Name | Kind | Needed | Purpose |
|------|------|--------|---------|
| `SEC_USER_AGENT` | Secret | Yes, for SEC EDGAR | A User-Agent with a contact address, as SEC requires, for example `cyber-incident-ledger security@example.org`. Without it the SEC source is skipped. |
| `NVD_API_KEY` | Secret | No | A higher NVD rate limit. |
| `ENABLE_LLM_SUMMARY` | Variable | No, default `false` | Turns on the optional LLM summary ([details](docs/ARCHITECTURE.md#optional-llm-summary)). |
| `ANTHROPIC_API_KEY` | Secret | Only with the LLM summary | An Anthropic API key. |

`GITHUB_TOKEN` is provided by Actions. Secrets go only into request headers and never into logs.

**GitHub Pages and the custom domain:**

1. Settings → Pages → Source: **GitHub Actions**.
2. Add a DNS record at your DNS provider for `harshagv.me`:

   | Type | Name | Value |
   |------|------|-------|
   | `CNAME` | `cyber-incident-ledger` | `harshagv.github.io` |

3. Settings → Pages → Custom domain: `cyber-incident-ledger.harshagv.me`. Once the certificate is
   issued, tick **Enforce HTTPS**. The repository's `CNAME` file, copied into each build, holds
   the same name.
4. Optionally, verify the domain under your account's Settings → Pages to prevent takeover.

**Branch protection.** Add a ruleset for `main` (Settings → Rules → Rulesets):

- Require a pull request before merging, with one approval, dismissing stale approvals.
- Require status checks: `python`, `site`, `dependency-review`, and the CodeQL `analyze` jobs.
- Block force pushes and deletions, and require linear history.
- Add **GitHub Actions** (the `github-actions[bot]` app) to the bypass list, so the scheduled
  update can push its data commit. It can push only what the update workflow writes, with a token
  limited to `contents: write`.

**Security features.** Turn on Dependabot alerts and security updates, secret scanning with push
protection, and private vulnerability reporting (Settings → Code security).

## Disclaimer

- **Best effort, no warranty.** The ledger is compiled from public sources, partly by automated
  tools. It can be wrong, incomplete or out of date, and is provided as is. Check the linked
  sources before relying on an entry.
- **Not a complete list.** An incident that is missing here may still have happened. Coverage is
  weaker in countries whose regulators publish no list of breached organisations, such as Australia.
- **No finding of fault.** Being listed does not mean an organisation was negligent or broke any
  law. `alleged` means reported but not confirmed.
- **Not advice.** Nothing here, including the incident response guide, is legal, financial or
  professional security advice.
- **No affiliation.** The project is independent. It is not endorsed by any organisation it names or
  links to, and names and trade marks belong to their owners.

If an entry about your organisation is wrong, see [Correcting an entry](#correcting-an-entry).

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability, and for how the pipeline and site are
hardened.

## Licences

- **Code** (everything outside `data/`, `INCIDENTS.md` and `feed.xml`): [MIT](LICENSE).
- **Data** (`data/`, `INCIDENTS.md`, `feed.xml`): [CC BY 4.0](LICENSE-DATA). Please credit
  "Cyber Incident Ledger" and link to this repository.
- **Linked sources keep their own rights.** The ledger stores headlines, short summaries written for
  this project, and links. The articles, advisories and filings it links to belong to their
  publishers and are covered by their own terms.
