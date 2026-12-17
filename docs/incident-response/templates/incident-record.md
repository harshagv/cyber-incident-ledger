# Incident record: [short title]

The single working document for one incident. The scribe keeps it current; the incident commander
owns it. Restrict access to the response team. Record all times in UTC.

## Summary

| Field | Value |
|-------|-------|
| Incident ID | [INC-YYYY-NNN] |
| Status | reported / triage / active / contained / recovering / monitoring / closed |
| Severity | [SEV1–4], set [UTC time] by [name] (see the change log below) |
| Category | [ransomware, data breach, exploited vulnerability, …] |
| Detected | [UTC time], by [monitoring / staff / customer / third party / attacker] |
| Earliest known activity | [UTC time, or "unknown"] |
| Contained | [UTC time] |
| Recovered | [UTC time] |
| Closed | [UTC time] |
| Ticket | [link] |
| Working channel / bridge | [link; note if out of band] |

**Current situation (update at every sync):** [Two or three sentences: what we know, what we are
doing, what we need.]

## Roles

| Role | Name | Backup | Contact |
|------|------|--------|---------|
| Incident commander | | | |
| Technical lead | | | |
| Scribe | | | |
| Communications lead | | | |
| Legal | | | |
| Executive sponsor | | | |
| Others | | | |

## Scope and impact

| | Known | Suspected | Ruled out |
|---|---|---|---|
| Systems and services | | | |
| Accounts | | | |
| Data (type, records, people) | | | |
| Customers and partners | | | |
| Business impact | | | |

**Initial access vector:** [known / suspected / unknown; evidence]

## Open questions

| # | Priority | Question | Owner | Answer (with evidence) |
|---|----------|----------|-------|------------------------|
| Q1 | High | Has any personal or customer data been accessed or taken? | | |
| Q2 | High | Does the attacker still have access anywhere? | | |
| Q3 | | | | |

## Decisions

| UTC time | Decision | Made by | Basis |
|----------|----------|---------|-------|
| | Declared incident at SEV[n] | | |

## Actions

| # | Priority | Action | Owner | Status | Due | Link |
|---|----------|--------|-------|--------|-----|------|
| A1 | | | | open / doing / done | | |

## Notifications

| Party (regulator, customer, insurer, law enforcement, partner) | Required? Basis | Deadline | Sent (UTC) | By | Reference |
|---|---|---|---|---|---|
| | | | | | |

## Activity log

Record observations, actions and communications as they happen, newest at the bottom. One line
per event.

| UTC time | Who | Type | Entry |
|----------|-----|------|-------|
| | | observation / action / decision / comms | |

## Severity change log

| UTC time | From | To | By | Reason |
|----------|------|----|----|--------|
| | | | | |

## Evidence register

| ID | Item | Source system | Collected by | Collected (UTC) | SHA-256 | Stored at | Custody form |
|----|------|---------------|--------------|-----------------|---------|-----------|--------------|
| E1 | | | | | | | |

## Indicators

| Type (IP, domain, hash, account, file path) | Value | First seen | Context | Shared with |
|---|---|---|---|---|
| | | | | |

## Closure

- [ ] Threat removed and systems recovered and monitored
- [ ] Required notifications made, or decision not to notify recorded
- [ ] Root cause and timeline recorded
- [ ] Follow-up actions filed with owners
- [ ] Evidence stored under retention rules
- [ ] Post-incident review scheduled (SEV1 and SEV2): [date]

Closed by [incident commander] at [UTC time]. Final severity [SEV] · category [category].
