"""ACSC / cyber.gov.au alerts and advisories (RSS) -> C3 / C6 candidates."""

from .gov_feed import GovFeedCollector


class SourceCollector(GovFeedCollector):
    agency = "ACSC"
    country = "AU"
