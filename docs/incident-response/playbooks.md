# Playbooks

Each playbook gives the first moves for one kind of incident. It works alongside the
[response lifecycle](lifecycle.md), adding the specifics for that kind. Each one ends with real
incidents of the same type from the ledger, worth reading before a tabletop exercise.

All times are guides. Adjust them to your [severity](classification.md#what-each-level-triggers).

## Ransomware

Also covers wipers and other destructive attacks. Today's ransomware is usually **double
extortion**: data is stolen before it is encrypted, so treat it as a data breach too until proven
otherwise.

**First hour**

- Declare at least SEV2; SEV1 if more than a handful of systems or any critical service is hit.
- Isolate affected hosts from the network (do not power them off: memory may hold keys and
  evidence). If spread is fast, isolate whole segments or cut internet egress.
- **Protect backups now:** take them offline or lock them, and disable the accounts that can
  delete them. Attackers target backups first.
- Disable compromised accounts; suspend remote access (VPN, remote desktop gateways) used by them.
- Tell legal and the executive sponsor; notify your insurer if your policy requires it.
- Photograph the ransom note; keep a copy of the encrypted files and the note. Do not reply.

**Then**

- Find patient zero and the initial access vector: phishing, exposed remote access, a stolen
  password, or an exploited edge device are the usual routes.
- Assume the directory and identity systems are compromised until shown otherwise; plan a full
  credential reset.
- Look for exfiltration (large outbound transfers, cloud-storage or file-transfer tools) to size
  the data breach and its notification duties.
- Check for a free decryptor at No More Ransom (<https://www.nomoreransom.org/>) before anyone
  considers payment.
- Recover by priority from known-good, scanned backups into a rebuilt, clean environment.

**Decisions:** whether to pay is an executive decision with legal advice (sanctions, reporting
duties and the real chance that decryption fails or data is still leaked). See
[talking to the attacker](communications.md#talking-to-the-attacker).

**In the ledger:** [WannaCry](https://cyber-incident-ledger.harshagv.me/incidents/2017-05-wannacry-ransomware/),
[NotPetya](https://cyber-incident-ledger.harshagv.me/incidents/2017-06-notpetya-destructive-malware/),
[Colonial Pipeline](https://cyber-incident-ledger.harshagv.me/incidents/2021-05-colonial-pipeline-ransomware/),
[Change Healthcare](https://cyber-incident-ledger.harshagv.me/incidents/2024-02-change-healthcare-cyberattack/),
and [every ransomware entry](https://cyber-incident-ledger.harshagv.me/explore/?type=ransomware).

## Data theft and exposure

For confirmed or suspected theft, leakage or accidental exposure of data, including a misconfigured
storage bucket and a supplier reporting that it lost your data.

**First hour**

- Stop the flow: close the exposure (make the bucket private, take the endpoint down), block the
  exfiltration channel, revoke the credentials or keys used.
- Tell legal and the privacy officer **now**: notification clocks may run from awareness (72 hours
  under GDPR, for example; see [notification obligations](communications.md#notification-obligations)).
- Preserve access logs for the affected store before they roll over.

**Then**

- Establish **what** data (fields, records, people, regions), **whose**, **since when**, and
  **whether it was actually accessed**, not just exposed. Access logs decide this; without them
  you may have to assume the worst.
- Rotate any secrets, tokens or passwords in the data.
- If an extortionist claims to hold the data, verify the sample they offer against your records;
  do not visit or link to leak sites from corporate systems, and never download leaked data
  beyond what counsel approves for verification.
- Prepare notices for regulators and affected people with legal, and brief customer support.

**In the ledger:** [Equifax](https://cyber-incident-ledger.harshagv.me/incidents/2017-09-equifax-data-breach/),
[Capital One](https://cyber-incident-ledger.harshagv.me/incidents/2019-07-capital-one-cloud-data-breach/),
[Optus](https://cyber-incident-ledger.harshagv.me/incidents/2022-09-optus-customer-data-breach/),
[Medibank](https://cyber-incident-ledger.harshagv.me/incidents/2022-10-medibank-customer-data-breach/),
and [every data breach entry](https://cyber-incident-ledger.harshagv.me/explore/?type=data-breach).

## Exploited vulnerability

For a vulnerability under active exploitation that affects your systems, typically after a vendor
advisory, a CISA Known Exploited Vulnerabilities (KEV) listing or a government alert. Includes
zero-days, where no patch exists yet.

**First hours**

- Find every instance: asset inventory, external attack-surface scans, software bills of materials.
  Internet-facing instances come first.
- Patch, or apply the vendor's mitigation, or take the service off the internet. Exploitation of
  edge devices (VPNs, firewalls, file-transfer appliances, mail servers) often starts within hours
  of disclosure.
- **Patching is not enough if you were exposed while vulnerable.** Hunt for compromise using the
  vendor's and agencies' indicators: web shells, new accounts, unexpected processes, outbound
  connections, and configuration changes since the vulnerability became exploitable.

**Then**

- If you find compromise, run the full [lifecycle](lifecycle.md) from containment; credentials and
  keys stored on or passing through the device should be considered exposed.
- Record which systems were vulnerable, for how long, and what checking found. Regulators and
  customers will ask.

**In the ledger:** [Log4Shell](https://cyber-incident-ledger.harshagv.me/incidents/2021-12-log4shell-apache-log4j-rce/),
[ProxyLogon](https://cyber-incident-ledger.harshagv.me/incidents/2021-03-proxylogon-exchange-hafnium/),
[MOVEit Transfer](https://cyber-incident-ledger.harshagv.me/incidents/2023-06-moveit-transfer-cl0p-mass-exploitation/),
and [every exploited vulnerability entry](https://cyber-incident-ledger.harshagv.me/explore/?type=exploited-vulnerability).

## Supply-chain compromise

For a compromised supplier, software package, update channel, or managed service provider that
gives an attacker a route into your environment.

**First hours**

- Identify where the affected product, version or supplier access exists in your estate.
- Cut the supplier's access (VPN accounts, remote-management agents, API keys, delegated admin
  rights) until they confirm it is clean; isolate or stop the compromised software.
- Get the supplier's and agencies' indicators and hunt for follow-on activity, which may be
  quieter and older than the supplier's disclosure suggests.

**Then**

- Rebuild from known-good versions; verify signatures and hashes of the replacement.
- Rotate every credential the compromised component could reach.
- Review what the supplier's access allowed, and whether it was more than it needed.
- Track your own notification duties: your customers may be affected through you.

**In the ledger:** [SolarWinds Orion](https://cyber-incident-ledger.harshagv.me/incidents/2020-12-solarwinds-orion-supply-chain-compromise/),
[Kaseya VSA](https://cyber-incident-ledger.harshagv.me/incidents/2021-07-kaseya-vsa-ransomware/),
[3CX](https://cyber-incident-ledger.harshagv.me/incidents/2023-03-3cx-desktopapp-supply-chain-compromise/),
[xz Utils](https://cyber-incident-ledger.harshagv.me/incidents/2024-03-xz-utils-backdoor/),
and [every supply-chain entry](https://cyber-incident-ledger.harshagv.me/explore/?type=supply-chain).

## Account takeover and business email compromise

For compromised user, administrator or service accounts, including mailbox takeover used to
divert payments.

**First hour**

- Reset the password **and** revoke all sessions and refresh tokens; remove MFA methods, app
  passwords, OAuth consents and devices the attacker registered.
- Remove malicious inbox rules (forwarding, auto-delete, move to obscure folders) and delegated
  access.
- If a payment was diverted: contact your bank and the receiving bank **immediately**, since
  recalling a transfer is time-critical, and report to law enforcement.

**Then**

- Review the account's sign-in and audit logs for the whole period of compromise: what was read,
  sent, downloaded, shared or changed, and which other accounts it touched.
- Warn people who received fraudulent messages from the account.
- For administrator accounts, treat as a full identity compromise: review role assignments,
  federation and app registrations across the tenant.
- Close the gap: phishing-resistant MFA, conditional access, blocking legacy authentication.

**In the ledger:** [Snowflake customer data theft](https://cyber-incident-ledger.harshagv.me/incidents/2024-06-snowflake-customer-data-theft-unc5537/),
where stolen credentials on accounts without MFA led to data theft from many organisations.

## Agentic intrusion

For attacks run by AI agents using frameworks such as ARTEX, AntiFox, HexStrike AI or CAIRN. The
signs are bursts of varied activity within seconds, instant retries after errors, and stolen
credentials used within minutes. Use it **together with** the playbook for what was hit.

**First hour**

- Declare at least SEV2 and contain on reasonable suspicion: privileged access can follow within hours.
- Cut all known paths at the same time. Blocking one address only moves the agents elsewhere.
- Disable compromised application and service identities, and keep them off until the tokens already
  issued have expired. Changing the secret alone does not end access.
- Search every burst of failed requests for the few that succeeded.

**Then**

- Follow the full [agentic intrusions playbook](agentic-intrusions.md). It covers identity containment
  for each cloud, then web, mobile, cloud, containers, code pipelines, SaaS, on-premises and AI services.

## Denial of service

For traffic floods or resource exhaustion that degrade or take down services.

**First hour**

- Confirm it is an attack and not a failure, a deployment or a legitimate traffic spike.
- Engage your DDoS protection provider, CDN or upstream ISP; most mitigation happens upstream.
- Apply rate limits, geo or ASN blocks and caching rules where they help; scale out if the
  service allows.
- Watch for a diversion: a denial-of-service attack is sometimes cover for an intrusion elsewhere.

**Then**

- Keep customers informed through a status page hosted elsewhere.
- Record traffic characteristics and timings; they help your provider and law enforcement.
- Afterwards, review capacity, provider contracts and runbooks for always-on protection.

**In the ledger:** [Dyn and the Mirai botnet](https://cyber-incident-ledger.harshagv.me/incidents/2016-10-dyn-dns-ddos-mirai/),
and [every denial-of-service entry](https://cyber-incident-ledger.harshagv.me/explore/?type=ddos).
