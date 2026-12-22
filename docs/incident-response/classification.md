# Classification and severity

Every incident gets a **category** (what kind of incident it is) and a **severity** (how much it
matters to the organisation right now). The category picks the [playbook](playbooks.md); the
severity sets the pace, the people and the paperwork.

Classify early and revise often. The first classification is a best guess from little
information. Raise it as soon as evidence points higher. Lower it only with evidence, and record why.

## Categories

Most categories match the incident types used in the ledger, so you can look up how comparable
incidents unfolded elsewhere. An incident can have more than one. *Agentic intrusion* describes how
an attack is run, so always pair it with another category.

| Category | Typical signs | Playbook |
|----------|---------------|----------|
| **Ransomware** | Encrypted files, ransom notes, mass file renames, backup deletion, sudden loss of many systems | [Ransomware](playbooks.md#ransomware) |
| **Data breach** | Data found outside the organisation, unusual bulk downloads or exports, an extortion message, a supplier reporting exposure of your data | [Data theft and exposure](playbooks.md#data-theft-and-exposure) |
| **Exploited vulnerability** | A vulnerability in your estate is being exploited (often after a CISA KEV listing or vendor advisory), suspicious requests to internet-facing services, unexpected web shells | [Exploited vulnerability](playbooks.md#exploited-vulnerability) |
| **Zero-day exploitation** | As above, but no patch exists yet | [Exploited vulnerability](playbooks.md#exploited-vulnerability) |
| **Supply-chain compromise** | A supplier, software package, update or managed service provider used to reach you | [Supply-chain compromise](playbooks.md#supply-chain-compromise) |
| **Account compromise** | Impossible-travel sign-ins, new MFA devices, mailbox rules forwarding mail, password-reset floods, fraudulent payment requests | [Account takeover and business email compromise](playbooks.md#account-takeover-and-business-email-compromise) |
| **Agentic intrusion** | Bursts of varied requests within seconds, instant retries after errors, stolen credentials used within minutes, several attack paths at once | [Agentic intrusions](agentic-intrusions.md), with the playbook for whatever was hit |
| **Malware** | Endpoint alerts, beaconing to unknown hosts, unexpected processes or scheduled tasks | Use the [response lifecycle](lifecycle.md); add the ransomware playbook if it spreads |
| **Wiper / destructive attack** | Systems or data deliberately destroyed rather than encrypted | [Ransomware](playbooks.md#ransomware) (containment and recovery are the same) |
| **Espionage** | Long-term, quiet access, often attributed to a state-backed group | [Response lifecycle](lifecycle.md), with extra care: assume the attacker watches your response |
| **Denial of service** | Services slow or unreachable under abnormal traffic | [Denial of service](playbooks.md#denial-of-service) |
| **Financial theft** | Diverted payments, fraudulent transfers | [Account takeover and business email compromise](playbooks.md#account-takeover-and-business-email-compromise) |
| **Misconfiguration** | Data or systems exposed by mistake, with no attacker known (yet) | [Data theft and exposure](playbooks.md#data-theft-and-exposure) |
| **Other** | Anything else, including insider misuse and lost or stolen devices | [Response lifecycle](lifecycle.md) |

## Severity levels

Assess four kinds of impact and take the **highest** level any of them reaches.

| Level | Service impact | Data impact | Scope | Recoverability |
|-------|----------------|-------------|-------|----------------|
| **SEV1: critical** | Critical services down or unsafe for many customers, or safety at risk | Confirmed theft, exposure or destruction of sensitive data (personal, financial, health, credentials, secrets) at scale | Organisation-wide, or attacker has privileged control (for example domain admin, cloud root) | Unknown, or recovery needs outside help or rebuilding from backups |
| **SEV2: high** | Important service degraded, or down for some customers | Sensitive data likely accessed, or limited confirmed exposure | Several systems or one business unit; attacker active | Recoverable with significant effort |
| **SEV3: medium** | Minor or internal service impact | Non-sensitive data affected, or sensitive data access unconfirmed | One system or account, contained | Recoverable with existing resources |
| **SEV4: low** | None noticeable | None | Single device or attempt, blocked or quickly contained | Routine |

Two rules override the table:

- **Notification risk raises the floor.** If an incident may trigger a legal or contractual
  notification (see [communication and escalation](communications.md#notification-obligations)),
  treat it as at least SEV2 until legal has assessed it. Deadlines start when you become aware,
  not when you finish investigating.
- **Uncertainty rounds up.** If you cannot yet tell whether something is SEV2 or SEV1, run it as SEV1.

## What each level triggers

| | SEV1 | SEV2 | SEV3 | SEV4 |
|---|---|---|---|---|
| Response starts | Immediately, 24×7 | Within 1 hour, 24×7 | Same business day | Next business day |
| Incident commander | Experienced commander, dedicated | Named commander | On-call responder | On-call responder |
| Sync meetings | Continuous bridge, check-in at least hourly | At least twice daily | Daily | As needed |
| Executive sponsor told | At once, then every 4 hours or on change | Within 4 hours, then daily | In the weekly summary | No |
| Legal and privacy involved | At once | If data or notice is in question | If data is in question | No |
| [Incident record](templates/incident-record.md) | Required | Required | Required | Ticket is enough |
| [Post-incident review](post-incident-review.md) | Required, within 2 weeks | Required, within 3 weeks | Optional | No |

## Status values

Use these in the incident record and in [status updates](templates/status-update.md):

`reported` → `triage` → `active` (investigating and containing) → `contained` →
`recovering` → `monitoring` → `closed`, or `closed – not an incident` after triage.
