# Incident response guide

The ledger records what happened to other organisations. This guide is about what to do when it
happens to yours. It is a practical, vendor-neutral framework that a small or mid-sized security
team can adopt as written, or trim and adapt for its own organisation.

It follows the lifecycle in NIST SP 800-61 Rev. 3, which ties incident response to the
NIST Cybersecurity Framework 2.0: *Govern* and *Identify* set the ground rules, *Protect* and
*Detect* reduce and surface incidents, and *Respond* and *Recover* handle them. Where this guide
gives a number (a deadline, an update cadence), treat it as a sensible default to tune, except
where a law or contract fixes it.

## How to use it

- **Before an incident:** read the [policy](policy.md), assign the [roles](roles.md), agree the
  [classification and severity levels](classification.md), and work through the
  [readiness checklist](preparation-checklist.md). Run a tabletop exercise using one of the
  [playbooks](playbooks.md).
- **During an incident:** open an [incident record](templates/incident-record.md), follow the
  [response lifecycle](lifecycle.md), protect [evidence](evidence.md), and keep people informed
  through the [communication and escalation plan](communications.md).
- **After an incident:** hold a [post-incident review](post-incident-review.md), track its actions to
  completion, and update this guide with what you learned.

## Contents

| Document | What it covers |
|----------|----------------|
| [Policy and objectives](policy.md) | Scope, authority, principles and what "done" means. |
| [Roles and responsibilities](roles.md) | Who leads, who decides, who does the work, and who is told. |
| [Classification and severity](classification.md) | Incident categories, four severity levels, and what each level triggers. |
| [Response lifecycle](lifecycle.md) | Step by step: detect and report, triage, contain, eradicate, recover, close. |
| [Evidence handling](evidence.md) | Collecting, preserving and recording evidence so it stays usable. |
| [Communication and escalation](communications.md) | Internal updates, executive escalation, regulators, customers, law enforcement. |
| [Playbooks](playbooks.md) | First moves for ransomware, data theft, exploited vulnerabilities, supply-chain compromise, account takeover, AI-driven intrusions and denial of service. |
| [Agentic intrusions](agentic-intrusions.md) | Responding to attacks run by AI agents (ARTEX, AntiFox, HexStrike AI, CAIRN) across web, mobile, cloud, containers, code, SaaS and on-premises. |
| [Post-incident review and metrics](post-incident-review.md) | Blameless reviews, follow-up actions and measuring the programme. |
| [Readiness checklist](preparation-checklist.md) | What to have in place before you need it. |

### Templates

Copy these into your own document system at the start of an incident.

| Template | Use it for |
|----------|------------|
| [Incident report](templates/incident-report.md) | The first report of a suspected incident, from anyone. |
| [Incident record](templates/incident-record.md) | The single working document for an incident: status, decisions, actions, activity log, evidence register. |
| [Status update](templates/status-update.md) | Regular updates to stakeholders and executives. |
| [Chain of custody](templates/chain-of-custody.md) | Tracking each item of evidence from collection to disposal. |
| [Post-incident review](templates/post-incident-review.md) | The blameless review held after the incident closes. |

A filled-in [worked example](examples/example-incident-record.md) shows what a complete record
looks like for a fictional ransomware incident.

## How this relates to the ledger

The ledger and this guide use the same incident types (ransomware, data breach, exploited
vulnerability, supply-chain compromise and so on), and each [playbook](playbooks.md) links to real
incidents of that type in the ledger. Reading how comparable incidents unfolded, and what their
victims disclosed afterwards, is one of the cheapest forms of preparation.

The two severity scales are different on purpose. The ledger's `notable`, `high` and `critical`
rank **public, historical impact** across the whole industry, computed from the evidence (see the
[inclusion criteria](../INCLUSION_CRITERIA.md)). The `SEV1` to `SEV4` levels in this guide rank the
**impact on your organisation right now**, so you can decide how hard and how fast to respond.

## Sources and further reading

This guide is original work written for this project. It draws on public guidance, mainly:

- NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity
  Risk Management*: <https://csrc.nist.gov/pubs/sp/800/61/r3/final>
- NIST Cybersecurity Framework 2.0: <https://www.nist.gov/cyberframework>
- RFC 3227, *Guidelines for Evidence Collection and Archiving*:
  <https://www.rfc-editor.org/rfc/rfc3227>
- CISA, *#StopRansomware Guide*: <https://www.cisa.gov/stopransomware/ransomware-guide>
- Microsoft Detection and Response Team, *Containment and Recovery Operation Guidance in the Fight
  Against Agentic Intrusions*:
  <https://techcommunity.microsoft.com/blog/microsoft-defender-experts/containment-and-recovery-operation-guidance-in-the-fight-against-agentic-intrusi/4582026>
  (the basis of the [agentic intrusions](agentic-intrusions.md) playbook, which lists its other sources)

Nothing in this guide is legal advice. Notification duties depend on where you operate, your
sector and your contracts; confirm them with counsel before you need them.
