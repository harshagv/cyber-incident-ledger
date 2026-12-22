# Communication and escalation

During an incident, people fill silence with guesses. Regular, accurate updates (including
"nothing new, next update at 15:00 UTC") keep stakeholders calm and stop them interrupting the
responders.

## Principles

- **One voice.** The communications lead owns every message that leaves the response team; only
  approved spokespeople talk to the press.
- **Facts, not speculation.** Say what is known, what is not yet known, what is being done, and
  when the next update is due. Do not name an attacker, guess at a cause or promise a time to
  recovery until the evidence supports it.
- **Need to know.** Share details only as widely as necessary. Never put sensitive specifics
  (vulnerable systems, attacker indicators, affected individuals) in a broadly shared update.
- **Assume you are being read.** If email, chat or identity systems may be compromised, move the
  response to out-of-band channels: a separate chat workspace, phone bridges, or personal devices
  under an agreed plan. Do not discuss the response on systems the attacker may control.
- **Keep a copy.** Every external notice, and every statement made to a regulator, customer or
  journalist, goes into the incident record.

## Internal updates and escalation

Use the [status update](templates/status-update.md) template. The cadence follows
[severity](classification.md#what-each-level-triggers):

| Audience | SEV1 | SEV2 | SEV3 |
|----------|------|------|------|
| Response team | Continuous bridge, hourly check-in | Twice daily sync | Daily |
| Executive sponsor | At once, then every 4 hours or on major change | Within 4 hours, then daily | Weekly summary |
| Affected business owners | Every 4 hours | Daily | On change |
| All staff | Only if they need to act or will notice (for example, systems offline) | Rarely | No |

**Escalate immediately** to the executive sponsor, outside the normal cadence, when:

- severity rises to SEV1;
- sensitive data is confirmed stolen or exposed, or a notification duty is likely;
- the attacker makes contact, demands a ransom, or threatens to publish;
- a containment action will take a customer-facing service offline;
- the media, a regulator or law enforcement makes contact; or
- the response needs money, people or decisions beyond the commander's authority.

## Notification obligations

Many incidents carry legal or contractual duties to notify, and the deadlines are short. Map yours
**before** an incident, with counsel: which laws apply to your sectors and locations, what each
requires, who sends the notice, and how. The table lists widely applicable examples; it is not
complete and not legal advice.

| Regime | Who it applies to | Deadline (summary) | Primary source |
|--------|-------------------|--------------------|----------------|
| **EU and UK GDPR**, personal data breach | Controllers of personal data of people in the EU or UK | To the supervisory authority without undue delay and, where feasible, within **72 hours** of becoming aware, unless unlikely to cause risk; to affected people without undue delay if the risk is high | [Regulation (EU) 2016/679, arts. 33–34](https://eur-lex.europa.eu/eli/reg/2016/679/oj) |
| **EU NIS2 Directive** | Essential and important entities in the sectors it covers | Early warning within **24 hours** of becoming aware of a significant incident; incident notification within **72 hours**; final report within **one month** | [Directive (EU) 2022/2555, art. 23](https://eur-lex.europa.eu/eli/dir/2022/2555/oj) |
| **US SEC**, Form 8-K Item 1.05 | US-listed public companies | Within **four business days** of determining that an incident is material | [SEC final rule, 2023](https://www.sec.gov/newsroom/press-releases/2023-139) |
| **US HIPAA** Breach Notification Rule | Covered entities and business associates handling health information | Affected individuals without unreasonable delay and no later than **60 days** after discovery; HHS and, for over 500 residents of a state, the media | [HHS breach notification rule](https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html) |
| **Australia**, Notifiable Data Breaches scheme | Organisations covered by the Privacy Act 1988 | Assess a suspected eligible breach within **30 days**; notify the OAIC and affected individuals as soon as practicable once it is eligible | [OAIC: Notifiable Data Breach scheme guidance](https://www.oaic.gov.au/privacy/privacy-guidance-for-organisations-and-government-agencies/preventing-preparing-for-and-responding-to-data-breaches/data-breach-preparation-and-response/part-4-notifiable-data-breach-ndb-scheme) |
| **Contracts** | Anyone with customer, partner or supplier agreements | Often 24–72 hours, sometimes less | Your contracts |
| **Insurance** | Policyholders | Often "as soon as practicable", and before engaging vendors | Your policy |

US states, other countries and individual sectors (finance, energy, telecoms, government
contractors) add their own rules, and new ones appear often. Check them at least annually.

## Customers and the public

- Prepare **holding statements** in advance for the likely scenarios, so the first public words are
  not drafted in a crisis.
- Tell affected customers what happened, what data or service was affected, what you are doing,
  what they should do, and how to contact you. Give practical protective steps where there are
  any (for example, reset passwords, watch for phishing that uses the stolen data).
- Make sure customer support has the approved statement and an escalation route before notices go
  out.
- Correct the record promptly if early statements turn out to be wrong.

## Law enforcement and government

Reporting helps others and may help you: agencies can share indicators, warn of related
activity, and sometimes provide decryption keys. Report through the national channel:

| Country | Where to report |
|---------|-----------------|
| United States | CISA: <https://www.cisa.gov/report>; FBI Internet Crime Complaint Center: <https://www.ic3.gov/> |
| United Kingdom | NCSC: <https://report.ncsc.gov.uk/>; Action Fraud for fraud and cybercrime |
| Australia | ASD's ACSC (incidents and vulnerabilities; cybercrime goes to ReportCyber from the same page): <https://www.cyber.gov.au/report-a-cyber-security-incident> |
| EU member states | Your national CSIRT, listed by the EU CSIRTs Network: <https://csirtsnetwork.eu/> |

Involve legal before sharing evidence, and record what you shared, with whom and when.

## Talking to the attacker

Do not engage an extortionist without a decision from the executive sponsor and advice from legal
and, ideally, an experienced negotiator. Paying a ransom may be illegal if the recipient is
sanctioned, may have to be reported, and does not guarantee that data is deleted or that
decryption works. Record every contact.
