"""JPCERT/CC English alerts (RSS 1.0 / RDF) -> C3 candidates."""

import re

from .gov_feed import GovFeedCollector


class SourceCollector(GovFeedCollector):
    agency = "JPCERT/CC"
    country = "JP"

    def clean_title(self, title: str) -> str:
        return re.sub(r"^(Security Alert:\s*)?(\[Updated\]\s*)?", "", title)
