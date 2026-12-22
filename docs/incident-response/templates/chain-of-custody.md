# Chain of custody

One form per evidence item. It records everyone who has held or handled the item from collection
to disposal, so its integrity can be shown later. Use it for physical items and for anything that
may be used in legal, regulatory or insurance proceedings.

## Item

| Field | Value |
|-------|-------|
| Incident ID | |
| Evidence ID (matches the incident record) | |
| Description (make, model, serial number; or file name and type) | |
| Source (system, location, owner) | |
| Collected by | |
| Collected (UTC) | |
| Method and tool, with version | |
| SHA-256 at collection | |
| Storage location | |
| Sealed / tamper-evident bag number | |

## Custody log

Every transfer, access or analysis, in order. Re-check the hash whenever the item is copied or
moved.

| # | UTC time | Released by | Received by | Purpose | SHA-256 verified? | Signatures |
|---|----------|-------------|-------------|---------|-------------------|------------|
| 1 | | | | Collection | | |
| 2 | | | | | | |

## Disposal

| Field | Value |
|-------|-------|
| Authorised by (and legal hold confirmed lifted) | |
| Method | |
| Date (UTC) | |
| Witness | |
