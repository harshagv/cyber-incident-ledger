"""NCSC-UK news and reports (RSS) -> C3 / C6 candidates.

The news feed mixes incident advisories with corporate news, so the shared
routine-content filter does most of the work here.
"""

import re

from .gov_feed import GovFeedCollector


class SourceCollector(GovFeedCollector):
    agency = "NCSC-UK"
    country = "GB"
    exclude = re.compile(
        r"\b(CyberFirst|Cyber Essentials|award|conference|CYBERUK|"
        r"apprentice|competition|blog)\b",
        re.I,
    )
