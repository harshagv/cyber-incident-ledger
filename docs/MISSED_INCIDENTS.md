# Missed incidents, December 2026

In late December 2026 nine groups of incidents were found to be missing from the ledger. This page
records why, what changed, and what can still be missed. The cases are kept as tests in
[`tests/fixtures/missed_incidents.yaml`](../tests/fixtures/missed_incidents.yaml), so they cannot
quietly stop being found.

**Certainty.** *Confirmed* means it was seen in the run logs, the stored data or by running the old
code. *Likely* means the evidence points one way but cannot settle it: a news feed holds only its
newest items, so what it carried days earlier cannot be replayed.

## Why each one was missed

| Incident | Cause | Certainty | Where it stands |
|---|---|---|---|
| Google (Gemini model code) | Alphabet's filing came out on 29 December, after that day's run. The next scheduled run, at 00:51 UTC on 30 December, was skipped by the 36-hour gate. | Confirmed | The run of 30 December still missed it: see [the SEC search](#found-on-31-december-the-sec-search) |
| Synnex Australia | No source the ledger reads carried it. The first public notice found, from Huntress on 27 December, came before the last run, so timing was not the cause. | Likely | Entry added from the company's notice (C4) |
| Golf Australia | No source the ledger reads carried it. | Likely | Entry added from its own notice (C7) |
| HelloFresh | Not carried by the nine news feeds then in use. The old code would also have dropped both test headlines. | Likely | Waiting: official notice, but no criterion met yet |
| NSW Police | **Found.** Reported on 16 December and on the review list from 22 December, but nothing told an editor to look. | Confirmed | Waiting: no official page found |
| Phoenix Contact | Not carried by any feed then in use, and the old code could not pick the name out of such a headline. | Likely; the name fault is confirmed | Waiting: official notice, but no criterion met yet |
| Fnac España | No Spanish source, and the old code read English only. | Likely; the language fault is confirmed | Waiting: no public notice found |
| Omnia Agents | One line on another tracker, and nothing else. | Unresolved | The incident itself is unverified |
| Indian banks (Bandhan, Axis, Kotak Mahindra, Punjab & Sind, Indian Bank) | No Indian or worldwide source. The old code also dropped every test report: it could not read the names of Kotak Mahindra, Punjab & Sind or Indian Bank, and discarded the others because they hinted at no criterion. | Likely; the dropping is confirmed | Leads: exchange filings to check for C7 |
| HDFC Bank | Only a technical fault was reported in December. | Confirmed | Correctly left out |
| University of Queensland | No source the ledger reads carried it, and the old code did not know "social engineering attack". | Likely; the wording fault is confirmed | Waiting: official page, but no criterion met yet |

None was lost to deduplication, a severity threshold or an AI decision: discovery used no AI.

## Faults behind them

1. **Too few sources.** Nine English news feeds, and no search.
2. **Gaps in time.** Runs were 48 to 52 hours apart, while some feeds hold far less: about 30 hours
   for BleepingComputer and 8 for The Record. Whatever had rolled off was never seen.
3. **Reports dropped without a trace.** An incident that hinted at no criterion, or whose
   organisation was not recognised, was discarded and not counted. On 29 December, 72 reports were
   held and only 18 were listed.
4. **Success hid failure.** The 29 December run was green with 3 of 25 sources down. One of them, the
   ACSC feed, had never worked from GitHub.
5. **Leads reached nobody.** The review list was a file that someone had to remember to open.

## What changed

| Fault | Fix |
|---|---|
| Sources | Ten more outlets in seven languages, and a worldwide news search through GDELT |
| Time | A run every day at 11:59 PM Sydney time, a 12-hour gate, and feeds read back to the last run that worked |
| Dropped reports | Every incident at a named organisation is listed; the rest are logged with a reason in `data/rejected_leads.json` |
| Hidden failure | Each run is marked complete or partial, with counts, warnings and a history in `data/run_history.json` |
| Leads | One GitHub issue lists the leads that are ready to check |

The rule for entries did not change. An entry still needs an official source, and news still never
creates one.

## Measured before and after

| Test | Before | After |
|---|---:|---:|
| The 20 named incidents in the test file, given the same reports | 3 listed | 20 listed |
| 2,622 real headlines saved on 30 December: recognised as an incident | 383 | 607 |
| The same headlines: with an organisation recognised | 113 | 209 |
| Leads on the review list after reading the live news feeds on 30 December | 19 | 77 |

The first row uses headlines written for the tests, so it shows that known faults are fixed, not how
well the ledger does on new ones. The next two count headlines, not separate
incidents. All but the first include some mistakes, which an editor rejects.

## Found on 31 December: the SEC search

The first run with these changes linked Alphabet's filing from the news but did not create an entry.
The cause was older than anything above. The collector asked the SEC's search for forms
`8-K,8-K/A`, and for that the SEC returns **amended filings only**. It had returned the same 11
amended filings on every run since the project began, and no original one.

| Search, December 2024 to December 2026 | Filings under Item 1.05 | Of these, originals | Alphabet |
|---|---:|---:|---|
| `forms=8-K,8-K/A` (before) | 11 | 0 | missing |
| `forms=8-K` (now) | 47 | 36 | found |

The earlier test for Google did not catch this because its SEC answer was written by hand. The tests
now use the answers the SEC really gave to both searches, and the collector warns when only amended
filings come back.

On a copy of the dataset the corrected search adds 23 entries and improves 11. The 36 originals are
not 36 entries because several describe an incident already listed: an amended filing, a second
filing by the same company, or its later report to the US health regulator. A second run changes
nothing. Nine existing entries move to the month of the original filing. Their old addresses forward to
the new ones ([how it works](ARCHITECTURE.md#entries-that-move)).

The same run listed leads that were not organisations ("Navidad", "Große Welle"), put Google in India
because of one headline, and linked to a forum that trades in leaked music. New rules cover each of
these, and leads already on the list are now checked against new rules on every run.

## What can still be missed

- **Incidents no source carries.** Synnex, Golf Australia, Phoenix Contact and the University of
  Queensland were in none of the old or new feeds, nor in GDELT, when checked on 30 December. They
  would be recognised if a source carried them, but nothing guarantees that one will.
- **GDELT is unreliable.** It often refuses requests. The run then goes on without it and says so.
- **Australian exchange filings.** The ASX terms forbid automated access.
- **Two official feeds.** CISA refuses GitHub's servers and the ACSC refuses every script, so a
  maintainer reads both every two weeks ([how](SOURCES.md#sources-read-by-hand)). When first read
  that way, on 31 December, CISA's feed held nothing new and the ACSC's gave one entry. The FBI's
  list, read every day, has most of CISA's joint advisories, but creates an entry only when the
  title names the state behind a campaign.
- **Names.** Some headlines name nobody, or in a shape the code does not know. These are in the
  rejection log, and the optional AI second look, which has not been tried on live data, can go
  through them.
- **People.** A lead becomes an entry only when an editor finds the official source.
