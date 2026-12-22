"""OAIC Notifiable Data Breaches reports (Australia).

DISABLED in config/sources.yaml. The reports are aggregate statistics: they never name
the entities that notified, so they cannot create or confirm an entry. The page
is also behind a browser challenge we do not bypass. This module keeps the
registry consistent and documents why; parse() validates the page and returns
no candidates. Australian C7 entries come from the entity's own public notice.
"""

from __future__ import annotations

from .base import Candidate, Collector, check_format


class SourceCollector(Collector):
    def parse(self, payload: bytes) -> list[Candidate]:
        check_format(payload, "html")
        self.items_seen = 0
        return []
