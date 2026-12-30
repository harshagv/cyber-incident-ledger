# Inclusion criteria

This ledger tracks **major** cybersecurity incidents. This page is the rulebook: what gets in, how each entry is scored, and how its status is decided. The same rules are enforced in code (`pipeline/criteria.py`, `pipeline/scoring.py`, `pipeline/validate.py` and `schema/incident.schema.json`). If this page and the code disagree, that is a bug; please open an issue.

## 1. Criteria

An incident qualifies if it meets **at least one** criterion. Every entry records the criteria it meets in `criteria_met`.

| # | Criterion | Evidence the pipeline needs |
|---|-----------|-----------------------------|
| **C1** | A data breach affecting **≥ 1,000,000** people or records. | A number in a regulator filing, breach dataset (for example Have I Been Pwned), victim statement or government notice. News figures never count. `records_affected` must be ≥ 1,000,000. |
| **C2** | A vulnerability in the **CISA Known Exploited Vulnerabilities (KEV)** catalog that is **CVSS ≥ 9.0** **and** affects a **widely deployed product**. | KEV listing plus NVD CVSS (highest of v4.0 / v3.1 / v3.0, primary score preferred). "Widely deployed" means the vendor and product appear in [`pipeline/widely_deployed.yaml`](../pipeline/widely_deployed.yaml), a reviewed list changed only by pull request. At least one CVE must be listed. A KEV entry that misses C2 can still qualify through another criterion, most often a government advisory about its exploitation (C3) or a named nation-state actor (C6). *Both conditions are required, not either: "either" would admit about half of all KEV additions (382 of 621 in the 24 months to December 2026 matched the product list alone) and swamp the ledger.* |
| **C3** | A government advisory from **CISA, ACSC (cyber.gov.au), NCSC-UK, CERT-EU, ENISA or JPCERT** about an active campaign or compromise. | The advisory itself as a Tier 1 source. Routine patch bulletins and generic guidance do not count; the advisory must describe exploitation in the wild, an active campaign, or a named compromise. |
| **C4** | A **supply-chain compromise**: poisoned package, build-system breach, compromised vendor update, or compromised managed service provider used to reach downstream victims. | `incident_types` must include `supply-chain`. Typosquatted packages with no evidence of real downstream installs do not count. |
| **C5** | A **ransomware, wiper or destructive attack** that causes a **public outage** at critical infrastructure, healthcare, government or a large enterprise. | A public statement, regulator filing or government notice describing service disruption. "Large enterprise" means listed on a major exchange, or ≥ 1,000 staff, or a household-name brand. |
| **C6** | A **nation-state cyber operation** (espionage, sabotage or theft) publicly attributed by a **government** or a **major vendor's threat-intelligence team**. | At least one entry in `threat_actors` with an `attribution_source_url`. Major vendors are those with a published, named threat-intelligence function (for example Microsoft, Google/Mandiant, CrowdStrike, Palo Alto Unit 42, Cisco Talos, ESET, Kaspersky, Recorded Future, Symantec, Secureworks, Proofpoint). |
| **C7** | A **material cybersecurity incident disclosed to a regulator**, for example an SEC Form 8-K **Item 1.05** filing, or a breach notification under Australia's **OAIC Notifiable Data Breaches** scheme that the entity has made public. | The filing or public notice as a Tier 2 source. (OAIC publishes aggregate statistics only, so Australian C7 entries come from the entity's own public notice or market announcement.) |
| **C8** | A **landmark historical incident**, hand-curated in `data/seed/landmarks.yaml`. | Real, checked source URLs. Facts that cannot be sourced are left out, not guessed. |
| **C9** | A **theft of funds or crypto-assets worth at least US$100 million**. | The amount in `funds_stolen_usd` (US dollars at the time of the theft), stated or confirmed by the victim, a regulator or a government agency (a Tier 1 or Tier 2 source that is not news). `incident_types` must include `financial-theft`. A news estimate alone does not count. |
| **C10** | A **confirmed compromise of a national government body**, or an attack that **disrupts a public service run by several government bodies** (for example benefits systems in many states). | A victim with sector `government` and an official statement from a government body (a Tier 1 or Tier 2 source on a government domain). Claimed by an editor, never derived from news; reports that an agency has not confirmed stay out. |

### What is excluded

- Incidents that meet no criterion, however newsworthy.
- Incidents known only from news reports, however many outlets carry them, or only from a leak-site post. An entry needs at least one official source: a government statement, regulator filing, court record, the victim's or vendor's own notice, published research or a curated breach dataset. Enforced by `pipeline/validate.py`.
- Anything that would require linking to leaked data, leak-site pages, paste sites or dumps.
- Names of private individuals, whether victims, employees or suspects. Victims are organisations only. Threat actors are recorded by group or campaign name, or by a name used in a government indictment or sanctions notice.
- Paywalled content. We link to it only if a free public summary exists, and we never summarise from behind the wall.
- Vulnerabilities with no evidence of exploitation in the wild.

## 2. Status

Every entry has exactly one status.

| Status | Meaning | Rule |
|--------|---------|------|
| `confirmed` | Established by an authoritative source. | At least one Tier 1 or Tier 2 source that is not a leak-site tracker. A victim's own public statement is a Tier 2 source. Enforced by the schema. |
| `alleged` | Reported but not yet confirmed. | An unverified breach-dataset record that no stronger source supports yet. News or a leak-site claim alone is not enough for an entry. |
| `disputed` | Credible sources disagree, or the named victim has publicly denied it. | Set by an editor, with the denial or conflicting source added to `sources`. The pipeline never moves an entry into or out of `disputed` on its own. |

**Upgrades.** When a merge brings in a stronger source, the pipeline upgrades `alleged → confirmed` and logs it in `data/merge_log.jsonl`. It never downgrades automatically.

## 3. Source tiers

Each source attached to an entry has a `tier` and a `kind`.

| Tier | Covers | Example `kind` values |
|------|--------|------------------------|
| **1** | Government agencies, national CERTs, official vulnerability data. | `government-advisory`, `vulnerability-database` |
| **2** | Regulator filings, court records, the victim's or vendor's own statements, major-vendor threat research, curated breach datasets, academic analyses. | `regulatory-filing`, `court-record`, `victim-statement`, `vendor-advisory`, `vendor-research`, `breach-dataset`, `academic`, `leak-site-tracker` |
| **3** | Reputable news and commentary. Used to find incidents and as extra reading on an entry. Never the only source, and never the source of a figure, a date or a criterion. | `news` |

`archive` marks a Wayback Machine copy of a source that has gone offline; it takes the tier of the original.

## 4. Severity

Severity is computed by a deterministic scoring function (`pipeline/scoring.py`). Points are added for each factor below, then mapped to a level.

### Points

| Factor | Points |
|--------|-------:|
| **Scale** (`records_affected`) ≥ 100,000,000 / ≥ 10,000,000 / ≥ 1,000,000 | +4 / +3 / +2 |
| **Highest CVSS** ≥ 9.0 / ≥ 7.0 | +2 / +1 |
| Any listed CVE is in **CISA KEV** | +1 |
| Highest **EPSS** probability ≥ 0.5 | +1 |
| KEV marks **known ransomware use** | +1 |
| Affects a **widely deployed product** | +1 |
| **Supply-chain** compromise (C4) | +3 |
| **Destructive outage** at a C5 target | +3 |
| Includes a **wiper** | +1 |
| **Nation-state attribution**: high / medium confidence | +2 / +1 |
| **Funds stolen** (`funds_stolen_usd`) ≥ US$1,000,000,000 / ≥ US$100,000,000 | +3 / +2 |
| Any victim in a **critical sector**: government, defense, healthcare, energy, water, telecommunications, transportation, finance | +1 |
| **Breadth**: ≥ 10 named victims, or victim sector `multiple` | +1 |
| **Two or more distinct government agencies** among the sources | +1 |
| Status `alleged` / `disputed` | −1 / −2 |

Factors that are unknown (for example `records_affected: null`) score zero. Each factor counts once, however many CVEs or victims trigger it.

### Levels

| Score | Severity |
|------:|----------|
| ≥ 8 | `critical` |
| 4 – 7 | `high` |
| ≤ 3 | `notable` |

**Floor:** C8 landmark incidents are never below `high`.

**Overrides.** An editor may set a different severity only by also writing `severity_override_reason`. Validation fails if the stored severity differs from the computed one and no reason is given.

### Worked examples

The first two and the last rows are real landmark entries, scored from the data stored in the ledger.

| Incident | Factors | Score | Severity |
|----------|---------|------:|----------|
| Equifax (2017) | 145M records +4, widely deployed product (Apache Struts) +1, government attribution high +2, finance +1 | 8 | critical |
| SolarWinds SUNBURST (2020) | supply-chain +3, government attribution high +2, widely deployed product +1, breadth +1, two or more agencies +1 | 8 | critical |
| A KEV-listed 9.8 CVE in a widely deployed VPN, high EPSS | CVSS +2, KEV +1, EPSS +1, widely deployed +1 | 5 | high |
| A 1.2M-record breach in a consumer app | records +2 | 2 | notable |
| CrowdStrike Falcon outage (2024, not a cyberattack) | breadth +1; landmark floor | 1 → floor | high |

## 5. Dates

- `date_disclosed` is the date the incident first became public. It is required and is the sort key.
- If only the month or year of disclosure is known (common for older incidents), the date is set to the first of that month or year and `date_precision` records how precise it really is. The ledger then shows only the month or year.
- `date_occurred` is when the intrusion or event began, if known, at whatever precision is known. It is `null` when unknown.
- The entry `id` starts with the year and month of `date_disclosed`.

## 6. Duplicates

Two records are treated as the same incident when their normalised victim names match (fuzzy match), they share an incident type, and their disclosure dates are within ±7 days. A news report can also join an entry for the same victim for up to 30 days after its disclosure, because coverage of a large incident runs for weeks; the run report lists every report that joined after the first 7 days, so an editor can check it is not a second incident. Titles are also fuzzy-matched as a second signal. When records merge, their sources are combined, the earliest disclosure date is kept, the status is upgraded if a stronger source has arrived, and the merge is logged in `data/merge_log.jsonl`. See [ARCHITECTURE.md](ARCHITECTURE.md) for the exact thresholds.

### Leads from the news

Every news report about an incident at a named organisation goes on `data/review_list.json`, whether or not it hints at a criterion. Reports that are turned away are logged with the reason in `data/rejected_leads.json`. An editor then:

1. looks for the filing, the organisation's own notice, or the government statement;
2. takes every fact from that source, above all the number affected, and never from the news;
3. adds the entry, or records in `data/review_decisions.yaml` that the lead was rejected or has no official source yet, with the date and reason.

Outlets that repeat the same company statement or the same attacker's claim count as one origin, not several. The number of separate origins only decides which leads to check first. Being on the list asserts nothing about the organisation.

### Other trackers

Lists kept by other trackers are used only by hand, about once a month, to see what the ledger missed. For anything missing, find the official source and work from that; if there is none, leave it out. Trackers are listed in `config/tracker_sites.yaml`, and validation refuses an entry that links to one.

## 7. Corrections

Spotted an error? Open a pull request that edits the incident's YAML file under `data/incidents/YYYY/` and adds a source for the correction. CI validates the change against the schema and these rules. See the README for details.
