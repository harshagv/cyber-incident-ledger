# Worked example: incident record for a ransomware attack

*A fictional example. "Northwind Freight" is an invented company, people are identified by role
only, and network addresses come from ranges reserved for documentation. It shows how a completed
[incident record](../templates/incident-record.md) reads at closure.*

## Summary

| Field | Value |
|-------|-------|
| Incident ID | INC-2026-014 |
| Status | closed |
| Severity | SEV1 (raised from SEV2 at 03:10) |
| Category | ransomware; data breach; exploited vulnerability |
| Detected | 2026-03-09 02:41 UTC, by EDR alert on a file server |
| Earliest known activity | 2026-03-04 22:15 UTC (VPN appliance exploited) |
| Contained | 2026-03-09 05:30 UTC |
| Recovered | 2026-03-12 18:00 UTC |
| Closed | 2026-04-08 16:00 UTC (after 27 days of heightened monitoring) |

**Final situation:** An attacker exploited a known vulnerability in the remote-access VPN
appliance, five days before encrypting two file servers and one warehouse-management database
server. About 40 GB of shipping documents and an HR spreadsheet with data on 1,140 current and
former staff were copied out first. Systems were restored from immutable backups; no ransom was
paid. The regulator, affected staff and the insurer were notified on time.

## Roles

| Role | Held by |
|------|---------|
| Incident commander | Security operations manager (handed to IT director 14:00–22:00 daily) |
| Technical lead | Senior infrastructure engineer, with a retained forensic firm from 06:00 on day 1 |
| Scribe | Security analyst |
| Communications lead | Head of communications |
| Legal | General counsel, with external privacy counsel |
| Executive sponsor | Chief operating officer |

## Scope and impact

| | Confirmed |
|---|---|
| Systems | VPN appliance; 2 file servers and 1 database server encrypted; 1 domain controller accessed |
| Accounts | 1 contractor VPN account; 2 domain administrator accounts |
| Data | ~40 GB of shipping documents; HR spreadsheet (names, addresses, tax file numbers) for 1,140 people |
| Customers | Shipment tracking unavailable for 31 hours; no customer personal data affected |

**Initial access vector:** exploitation of a vulnerability in the VPN appliance that the vendor
had patched 19 days earlier and that was on the CISA KEV catalog. The patch was scheduled but
not yet applied. Confirmed from appliance logs and the forensic firm's analysis.

## Decisions

| UTC time | Decision | Made by | Basis |
|----------|----------|---------|-------|
| 03-09 02:55 | Declared incident, SEV2 | On-call analyst | EDR ransomware alert on one server |
| 03-09 03:10 | Raised to SEV1 | Incident commander | Second server encrypted; domain admin account in use |
| 03-09 03:25 | Disconnect all sites from the internet and disable the VPN | Incident commander, COO informed | Active spread; VPN suspected |
| 03-09 07:40 | Do not engage the attacker; no payment | COO with general counsel | Clean backups confirmed; legal and sanctions advice |
| 03-10 11:00 | Notify the privacy regulator and affected staff | General counsel | Tax file numbers taken: likely serious harm |
| 03-11 09:00 | Rebuild domain controllers rather than clean them | Technical lead | Attacker held domain admin rights |

## Notifications

| Party | Basis | Deadline | Sent (UTC) | Reference |
|-------|-------|----------|------------|-----------|
| Cyber insurer | Policy condition | Before engaging vendors | 03-09 04:05 | Claim filed |
| National cyber agency | Voluntary report | n/a | 03-09 09:30 | Report reference recorded |
| Privacy regulator | Data breach notification law | As soon as practicable | 03-11 06:00 | Notice reference recorded |
| Affected staff (1,140) | Same | As soon as practicable | 03-11 08:00 | Letter and helpline |
| Key customers | Contract (48 hours, service outage) | 03-11 02:41 | 03-09 16:00 | Account managers briefed |

## Activity log (excerpt)

| UTC time | Who | Type | Entry |
|----------|-----|------|-------|
| 03-09 02:41 | EDR | observation | Ransomware behaviour on file server FS-02; process killed, host auto-isolated |
| 03-09 02:55 | On-call analyst | decision | Declared SEV2; paged incident commander |
| 03-09 03:05 | Technical lead | observation | FS-01 encrypted; logons from domain admin account ADM-07 at 02:20 |
| 03-09 03:10 | Incident commander | decision | Raised to SEV1; opened out-of-band bridge (corporate chat possibly exposed) |
| 03-09 03:25 | Network engineer | action | Internet egress cut at all sites; VPN disabled |
| 03-09 03:40 | Technical lead | action | Memory captured from DB-01 before isolation (E1) |
| 03-09 04:30 | Backup engineer | observation | Immutable backups intact; last clean copy 03-04 18:00 |
| 03-09 05:30 | Incident commander | decision | Contained: no new encryption or logons for 90 minutes |
| 03-09 13:20 | Forensic firm | observation | Exfiltration of ~40 GB to 203.0.113.50 on 03-07 and 03-08 |
| 03-10 09:45 | Technical lead | observation | HR spreadsheet among exfiltrated files |
| 03-12 18:00 | Incident commander | decision | All services restored; 30-day heightened monitoring begins |

## Evidence register (excerpt)

| ID | Item | Source | Stored at |
|----|------|--------|-----------|
| E1 | Memory image | DB-01 | Evidence tenant, SHA-256 recorded |
| E2 | VPN appliance logs, 02-20 to 03-09 | VPN | Evidence tenant |
| E3 | Firewall and proxy logs, 03-01 to 03-09 | SIEM export | Evidence tenant |
| E4 | Disk images | FS-01, FS-02 | Encrypted offline drives; custody forms CoC-1, CoC-2 |

## Outcome of the post-incident review

Contributing factors: critical edge-device patches followed the normal monthly cycle; the VPN
accepted password-only logins for contractors; there was no alert on large outbound transfers.
Actions: emergency patching within 72 hours for exploited vulnerabilities on internet-facing
systems; phishing-resistant MFA on all remote access; egress volume alerting; quarterly restore
tests, which this incident showed were worth the effort.
