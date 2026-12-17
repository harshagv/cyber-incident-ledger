# Incident response policy

A short policy gives the response team the authority to act quickly and tells everyone else what
to expect. Replace the bracketed placeholders, have it approved by an executive sponsor, and review
it at least once a year and after every SEV1.

## Purpose

To detect, contain and recover from security incidents quickly and consistently, limit harm to
[Organisation], its customers and partners, meet legal and contractual obligations, and learn from
every incident.

## Scope

This policy covers every system, service, device, account and data set that [Organisation] owns,
operates or is responsible for, including those run for it by suppliers and cloud providers, and
everyone who works for or on behalf of [Organisation].

A **security incident** is an event that actually or potentially compromises the confidentiality,
integrity or availability of information or systems, or that breaks a security policy. Examples:
malware or ransomware on a device, unauthorised access to an account, data sent to the wrong party,
exploitation of a vulnerability, a supplier reporting a breach that affects our data, or a
sustained denial-of-service attack.

An **event** is anything observable (an alert, a log line, a report) that may or may not turn out
to be an incident. Triage decides which.

## Objectives

1. **Protect people first**, then data, then systems, then reputation.
2. **Contain fast.** Stop the harm from spreading before investigating in depth.
3. **Preserve evidence** so the cause can be found and, where needed, proven.
4. **Meet every notification duty on time**, whether to regulators, customers, partners or insurers.
5. **Communicate accurately.** Say what is known, what is not, and when the next update is due.
6. **Restore with confidence**, so that a recovered system cannot be re-compromised the same way.
7. **Learn and improve.** Every SEV1 and SEV2 gets a blameless review with owned, dated actions.

## Authority

- The **incident commander** (see [roles](roles.md)) may, for the duration of an incident,
  isolate systems, disable accounts, revoke credentials and block network traffic, and may
  call on any team for help. Actions with major business impact, such as taking a customer-facing
  service offline, are agreed with the executive sponsor where time allows and reported to them
  where it does not.
- Only the **communications lead**, with legal review, speaks publicly about an incident.
- Decisions on **ransom payments** are reserved for the executive team, with legal advice, and must
  account for sanctions and reporting laws.

## Principles

- **Report early.** Anyone who suspects an incident reports it at once, through the published
  channel, without fear of blame. A false alarm costs minutes; a late report can cost months.
- **One commander, one record.** Each incident has exactly one incident commander at a time and
  one [incident record](templates/incident-record.md) that holds every decision, action and piece
  of evidence.
- **Need to know.** Incident details are shared only with people who need them. Assume an attacker
  may be reading normal channels until shown otherwise.
- **Blameless.** Reviews look for causes in systems and processes, not for people to blame.
- **Write it down.** If it is not in the record, it did not happen.

## Severity and escalation

Incidents are classified with the four levels in [classification and severity](classification.md).
The level sets who is involved, how often they are updated, and whether a review is required.
Anyone may raise the level; only the incident commander may lower it, and must record why.

## Closure

An incident is closed when the incident commander confirms that:

- the threat is removed and affected systems are restored and monitored;
- all notifications that are due have been made, or a decision not to notify is recorded with its
  reasoning;
- the incident record is complete and evidence is stored under its retention rules; and
- for SEV1 and SEV2, a post-incident review is scheduled.

## Ownership and review

- **Policy owner:** [Head of Security]
- **Executive sponsor:** [Executive]
- **Approved:** [date] · **Next review:** [date + 12 months]
