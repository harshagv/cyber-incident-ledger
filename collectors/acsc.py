"""ACSC / cyber.gov.au alerts and advisories (RSS) -> C3 / C6 candidates."""

import re

from .gov_feed import GovFeedCollector

_VULNERABILITY = re.compile(r"\bvulnerabilit(y|ies)\b", re.I)


class SourceCollector(GovFeedCollector):
    agency = "ACSC"
    country = "AU"

    def candidate_from_item(self, item):
        c = super().candidate_from_item(item)
        if c and not c.cves and _VULNERABILITY.search(c.title):
            # the feed often leaves out the CVE, and without it an entry that is already there
            # (from CISA's catalogue or NCSC-UK) would not be recognised as the same event
            c.role = "corroboration"
        return c
