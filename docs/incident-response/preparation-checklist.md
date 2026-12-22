# Readiness checklist

What to have in place before you need it. Work through it once to set up the programme, then
review it quarterly. Each item names its owner and the evidence that it is done.

## Governance

- [ ] **Policy approved.** The [incident response policy](policy.md) is adapted, approved by an
      executive sponsor, and published. *Evidence: signed-off policy with a review date.*
- [ ] **Programme owner named**, with the time and budget to run it.
- [ ] **Severity levels agreed** with business and technology leaders
      ([classification and severity](classification.md)), including who must be told at each level.
- [ ] **Notification duties mapped** with legal: which laws, regulators, contracts and insurers
      apply, their deadlines, and who sends each notice
      ([notification obligations](communications.md#notification-obligations)).
- [ ] **Ransom position discussed** by the executive team in advance, with legal advice on
      sanctions and reporting.

## People

- [ ] **Roles staffed:** at least two trained incident commanders and two technical leads, with an
      on-call rota that matches your hours of operation ([roles](roles.md)).
- [ ] **Contact list** for every role, supporting team, executive, supplier, insurer, retainer,
      regulator and law-enforcement contact, with out-of-hours numbers, stored where it is
      reachable when corporate systems are down. Checked quarterly.
- [ ] **Outside help arranged:** an incident response retainer or a named firm, approved by your
      insurer, with the contract signed before you need it.
- [ ] **Staff know how to report** a suspected incident, and what not to do.

## Tools and access

- [ ] **Reporting route** that works out of hours and outside your main systems, collecting the
      [incident report](templates/incident-report.md) fields.
- [ ] **Out-of-band communication:** a separate chat workspace or phone bridge the response team
      can move to if email, chat or identity is compromised.
- [ ] **Templates ready:** [incident record](templates/incident-record.md),
      [status update](templates/status-update.md), [chain of custody](templates/chain-of-custody.md)
      and [post-incident review](templates/post-incident-review.md) copied into your document system.
- [ ] **Ticketing:** an incident ticket type with restricted visibility.
- [ ] **Responder access:** break-glass administrator accounts, stored securely and tested, and
      responders' access to logs, EDR and cloud consoles without depending on the systems under
      investigation.
- [ ] **Evidence storage** isolated from production, with access control and logging
      ([evidence handling](evidence.md)).
- [ ] **Containment pre-approved:** the actions on-call staff may take without asking, and how long
      issued tokens stay valid on each platform you run
      ([agentic intrusions](agentic-intrusions.md#prepare-now)).

## Visibility

- [ ] **Asset inventory** of systems, owners, data held and internet exposure, kept current.
- [ ] **Logging:** identity, endpoint, cloud control plane, email, network and key applications
      log centrally, with retention long enough to investigate (90 days searchable and a year
      archived is a common baseline), and synchronised clocks.
- [ ] **Detection:** alerts for the playbook scenarios, each tested, routed to on-call, and with a
      linked response step.
- [ ] **Vulnerability intelligence:** you learn about actively exploited vulnerabilities in your
      products quickly (for example by watching the CISA KEV catalog and vendor advisories).

## Resilience

- [ ] **Backups** of critical systems and data are offline or immutable, protected from the
      accounts that run production, and **restores are tested** against recovery-time objectives.
- [ ] **Recovery priorities** agreed: which services come back first, and the minimum needed to
      operate.
- [ ] **Holding statements** drafted for the likely scenarios, approved by legal and comms.

## Practice

- [ ] **Tabletop exercise** at least twice a year, rotating through the [playbooks](playbooks.md),
      with the executive team at least once a year.
- [ ] **Technical drill** at least once a year: restore from backup, rotate privileged
      credentials, or isolate a segment for real.
- [ ] **Lessons applied:** actions from exercises and real incidents are tracked to completion,
      and this guide is updated.
