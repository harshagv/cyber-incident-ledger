# Evidence handling

Good evidence answers three questions: what happened, how sure are we, and can we prove it to
someone else (an insurer, a regulator, a court). Collect it deliberately, record how you got it,
and never work on the only copy.

If there is any chance of legal action, regulatory investigation or an insurance claim, involve
legal counsel before collecting evidence from people's devices or accounts, and follow their
direction on privilege and retention.

## Principles

1. **Preserve before you change.** Containment matters more, but where it is safe, capture
   volatile data before isolating, rebooting or rebuilding a system.
2. **Collect from most to least volatile.** RFC 3227's order, simplified:
   1. CPU state, memory, running processes, network connections, logged-in users;
   2. temporary files, swap and page files;
   3. disk contents;
   4. remote logs and monitoring data (which may roll over within days);
   5. physical configuration and network layout;
   6. archives and backups.
3. **Change as little as possible.** Use trusted tools from external media or an agent you
   already run; do not install new software on the system under investigation unless there is no
   alternative, and record it if you do.
4. **Work on copies.** Make a forensic image or export, verify its hash, store the original
   read-only, and analyse the copy.
5. **Record everything.** Who collected what, when, from where, how, and where it has been since.
6. **Keep time straight.** Record all times in UTC, note each system's clock offset, and keep
   systems synchronised to a common time source before you need to compare their logs.

## What to collect

| Source | Collect | Why it matters |
|--------|---------|----------------|
| Endpoints and servers | Memory image, running processes, network connections, autoruns, disk image or triage collection | Shows malware, tooling and persistence, some of which lives only in memory |
| Identity provider and directory | Sign-in and audit logs, MFA changes, admin role changes, app consents | Shows which accounts were used and how access was gained or kept |
| Cloud control planes | Audit logs (management events), access-key use, IAM changes, storage access logs | Cloud attacks often leave no trace on any host |
| Email | Message traces, mailbox audit logs, inbox and forwarding rules | Phishing, business email compromise and data leaving by mail |
| Network | Firewall, proxy, DNS, VPN and flow logs; packet captures if available | Command-and-control traffic and data exfiltration volumes |
| Applications | Web server, application and database logs; WAF events | Exploitation attempts and the data they touched |
| Security tools | EDR and SIEM alerts and timelines, antivirus quarantine | Detections, plus context on what normal looks like |
| People | Reporter statements, screenshots, the original phishing message as an attachment | First-hand facts that fade quickly |

**Extend retention first.** Early in an incident, stop log sources from rolling over: raise
retention, export to protected storage, and suspend automatic deletion of mailboxes and accounts
involved.

## Integrity and storage

- Hash every image and exported file (SHA-256) at collection and again on each transfer; record
  both values.
- Store evidence in an access-controlled location that the compromised environment cannot reach,
  such as a separate cloud account or tenant, or encrypted offline media.
- Limit access to named responders, and log access.
- Record each item in the evidence register of the [incident record](templates/incident-record.md),
  and track physical items and anything that may go to court on a
  [chain-of-custody form](templates/chain-of-custody.md).

## Privacy and proportionality

Evidence often holds personal data about employees, customers and third parties. Collect what the
investigation needs, restrict access, keep it only as long as legal and regulatory duties require,
and record the purpose. Some jurisdictions restrict monitoring or searching employee devices and
messages: check with legal and HR first.

## Working with outside parties

- **Forensic firms:** agree scope, evidence ownership and confidentiality in writing. Engaging
  them through counsel may preserve legal privilege in some jurisdictions.
- **Law enforcement:** they may ask you to preserve specific data or delay certain actions. Record
  every request and its source, and involve legal before handing over evidence.
- **Insurers:** many policies dictate which firms you may use and when you must notify. Check the
  policy before engaging anyone.

## Retention and disposal

Keep the incident record and evidence for the longest period required by law, regulation,
contract or an active legal hold, and at least long enough to support the post-incident review
and any claim. Dispose of evidence securely when retention ends, and record the disposal on the
chain-of-custody form.
