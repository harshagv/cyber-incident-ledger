# Response lifecycle

The procedure to follow from the first report to closure. The phases overlap in practice:
you will often contain one part of an incident while still scoping another. Work through them in
order for each affected system, and go back a phase whenever new evidence changes the picture.

| Phase | Goal | Done when |
|-------|------|-----------|
| [1. Detect and report](#1-detect-and-report) | Get suspected incidents to the responders fast | The report is acknowledged and logged |
| [2. Triage](#2-triage) | Decide whether it is an incident, and how serious | Severity, category and commander are set, or it is closed as not an incident |
| [3. Contain](#3-contain) | Stop the harm from growing | The attacker can no longer act or spread, and data loss has stopped |
| [4. Eradicate](#4-eradicate) | Remove the attacker and the way they got in | No attacker access, persistence or exploitable entry point remains |
| [5. Recover](#5-recover) | Return to normal service, safely | Systems are restored, validated and monitored |
| [6. Close and learn](#6-close-and-learn) | Finish the paperwork and improve | Closure criteria met and review scheduled |

Throughout every phase: keep the [incident record](templates/incident-record.md) current, protect
[evidence](evidence.md), and communicate on the cadence your [severity](classification.md) sets.

## 1. Detect and report

Incidents surface through monitoring alerts, staff reports, customers, suppliers, researchers,
law enforcement, journalists and, increasingly, the attacker's own extortion message.

- Publish **one easy reporting route** (a phone number and an address or form) that works out of
  hours and does not rely on systems an attacker may control. Collect reports with the
  [incident report](templates/incident-report.md) template.
- Tell staff what to do and what **not** to do: report at once; leave the device powered on but
  unplug it from the network if told to; do not delete, wipe, "clean up" or investigate alone;
  do not discuss it on normal chat or email if compromise of those is possible.
- The on-call responder **acknowledges** every report, opens a ticket, and starts triage.

## 2. Triage

Answer four questions quickly, with the evidence you have:

1. **Is it real?** Rule out false positives, authorised activity (penetration tests, change
   windows) and known issues. If it is not an incident, close it with the reason.
2. **What kind is it?** Pick the [category](classification.md#categories) and its playbook.
3. **How bad could it be?** Set the [severity](classification.md#severity-levels). Ask the system
   owner directly: "What is the worst thing that could happen if this is what it looks like?"
4. **Is the clock running?** If personal data, regulated data or a customer contract may be
   involved, tell legal now; notification deadlines may already have started.

Then: appoint the incident commander, open the incident record, set up a **private** working
channel and a call bridge (out of band if email, chat or identity systems may be compromised), and
brief the first responders.

## 3. Contain

Contain first, investigate second, but **capture volatile evidence before you change a system**
where you safely can (see [evidence handling](evidence.md)).

**Short-term containment** buys time:

- isolate affected hosts from the network using endpoint tools, switch ports or security groups,
  rather than powering them off;
- disable or reset compromised accounts, revoke sessions, tokens and API keys, and remove
  attacker-added MFA devices and mail rules;
- block known malicious addresses, domains and file hashes at the edge, proxy and endpoints;
- take exposed services offline, or put a vulnerable application behind a block rule, if a fix is
  not yet possible;
- stop data leaving: block the exfiltration channel and rotate any secrets that were exposed.

**Long-term containment** keeps the business running while you prepare eradication: temporary
fixes, extra monitoring on the affected segment, and clean alternative systems for critical work.

Expect the attacker to notice. A partial response can trigger destruction or a faster
exfiltration, so where the attacker is still active, plan coordinated containment that cuts all
known access at the same time.

## 4. Eradicate

Remove everything the attacker left and close the way they came in.

- Find the **initial access vector** and the full timeline. Eradication without a root cause is a
  guess.
- Remove malware, web shells, backdoor accounts, scheduled tasks, services, startup items and
  persistence in cloud and identity systems (OAuth apps, federation trusts, access keys, roles).
- Patch or mitigate the exploited weakness, everywhere it exists, not only where it was used.
- Reset credentials the attacker could have seen, in order of privilege. If a directory or
  identity provider was compromised, plan a full credential and trust reset (including service
  accounts and, for Active Directory, the KRBTGT account twice).
- **Rebuild rather than clean** systems where you cannot be confident of removal: compromised
  servers, domain controllers and anything with attacker root or administrator access.

## 5. Recover

Bring services back in priority order, and make sure the attacker cannot simply walk back in.

- Restore from **known-good** sources: backups taken before the earliest sign of compromise, or
  rebuilds from trusted images. Scan restored data before reconnecting it.
- Reconnect in stages, highest business priority first, with heightened monitoring on each.
- **Validate** each system before it carries production load: patched, hardened, credentials
  rotated, logging on, and the system owner's functional checks passed.
- Keep heightened monitoring for an agreed period (30 days is common for serious incidents);
  attackers often retry with what they learned.
- Confirm that business processes, not just systems, are working again.

## 6. Close and learn

- Check the [closure criteria](policy.md#closure) and record the final severity, category,
  impact, root cause and timeline in the incident record.
- Confirm every required notification was made, with dates and references.
- File follow-up actions with owners and dates, linked from the record.
- For SEV1 and SEV2, schedule the [post-incident review](post-incident-review.md) while memories
  are fresh.
- Store the record and evidence under your retention rules; lift legal holds only on legal advice.

## Decisions to record

Record these decisions in the incident record with who made them, when, and on what evidence:
the severity and each change to it; each containment action with business impact; any decision to
monitor an attacker instead of evicting them; any decision to notify or not notify; any contact
with the attacker; and closure.
