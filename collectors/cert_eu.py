"""CERT-EU security advisories and threat intelligence (RSS) -> C3 candidates.

Security advisories are mostly "critical vulnerability in X" notices: they
corroborate KEV entries by CVE and become primary only when they report
exploitation. Monthly "Cyber Brief" digests are skipped.
"""

import re

from .gov_feed import GovFeedCollector


class SourceCollector(GovFeedCollector):
    agency = "CERT-EU"
    country = None
    exclude = re.compile(r"\b(Cyber Brief|Threat Landscape|Annual Report)\b", re.I)

    def clean_title(self, title: str) -> str:
        return re.sub(r"^\d{4}-\d{3}:\s*", "", title)
