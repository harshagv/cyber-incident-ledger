# Roles and responsibilities

Roles, not job titles. In a small organisation one person may hold several roles; in a large
incident each role may be a team. What matters is that every role has a named person for this
incident, recorded in the [incident record](templates/incident-record.md), and a backup.

## Core response roles

### Incident commander

Owns the incident from declaration to closure. Does not need to be the most senior or the most
technical person; needs to be calm, organised and decisive.

- Declares the incident and sets and revises its [severity](classification.md).
- Assigns the other roles and makes sure the right experts are involved.
- Sets priorities and approves containment actions; resolves disagreements.
- Runs the regular sync and keeps the incident record current.
- Decides when to escalate, and when the incident is closed.
- Hands over explicitly, in writing, at shift changes. There is never a moment without a commander.

### Technical lead

Directs the investigation and the technical response.

- Scopes the incident: what is affected, how the attacker got in, what they did.
- Plans and coordinates containment, eradication and recovery with system owners.
- Makes sure evidence is collected before systems are changed (see [evidence handling](evidence.md)).
- Reports findings and confidence levels to the commander.

### Scribe

Keeps the record, so the commander and technical lead can think.

- Logs every significant observation, decision and action with a UTC timestamp and its owner.
- Tracks open questions and action items.
- Captures links to tickets, chat threads, call recordings and evidence.

### Communications lead

Owns every message that leaves the response team (see [communication and escalation](communications.md)).

- Drafts internal and executive [status updates](templates/status-update.md) on the agreed cadence.
- With legal, prepares notifications to regulators, customers, partners and the public.
- Is the only route for press and social-media enquiries.

## Supporting roles

| Role | Brought in when | Responsibilities |
|------|-----------------|------------------|
| **Subject-matter experts** (system owners, engineers, cloud, identity, network) | The incident touches their systems | Investigate and change their systems at the technical lead's direction; advise on business impact. |
| **Legal counsel** | Personal or confidential data may be affected, law enforcement is involved, or any external statement is planned | Advise on notification duties, privilege, contracts and evidence; review external messages. |
| **Privacy officer / DPO** | Personal data may be affected | Assess risk to individuals; lead regulator and data-subject notifications. |
| **Executive sponsor** | Every SEV1, and SEV2 with business impact | Approves high-impact decisions; receives updates; owns ransom and disclosure decisions with the executive team. |
| **HR** | An employee or contractor is involved | Advises on employment process; is told before any action against an individual. |
| **Customer support** | Customers are or may be affected | Receives approved holding statements and escalation routes. |
| **Third parties** (incident response retainer, forensics firm, insurer, cloud provider) | Skills or capacity run short, or contracts require it | As contracted. Notify the insurer early: many policies require it before you engage a firm. |

## Responsibility matrix

R = responsible (does it) · A = accountable (one per row) · C = consulted · I = informed

| Activity | Commander | Technical lead | Scribe | Comms lead | Legal | Exec sponsor |
|----------|:---------:|:--------------:|:------:|:----------:|:-----:|:------------:|
| Declare incident, set severity | A/R | C | I | I | I | I |
| Scope and investigate | A | R | I | | | |
| Approve containment | A | R | I | I | C | C (SEV1) |
| Preserve evidence | A | R | R | | C | |
| Keep the incident record | A | C | R | | | |
| Internal status updates | A | C | C | R | | I |
| Regulator and customer notices | C | C | | R | A | I |
| Public statements | C | | | R | C | A |
| Ransom decision | C | C | | C | C | A |
| Close incident | A/R | C | C | I | C | I |
| Post-incident review | A | R | R | C | C | I |

## Keeping the roster current

Keep an on-call rota for incident commanders and technical leads, a contact list for every
supporting role (with out-of-hours numbers and backups), and the contact details for your
retainer, insurer and key suppliers. Store a copy somewhere that still works if your primary
identity provider, email or chat is down. Check it quarterly (see the
[readiness checklist](preparation-checklist.md)).
