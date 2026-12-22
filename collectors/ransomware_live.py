"""ransomware.live leak-site claims -> corroboration only, always alleged.

DISABLED in config/sources.yaml until its terms allow this use. A leak-site claim on
its own meets no criterion, so these candidates can only attach to an entry
that already exists (for example a C5 outage the victim announced). We never
store or link the claim URL on the leak site itself.
"""

from __future__ import annotations

from urllib.parse import quote

from .base import (
    Candidate,
    Collector,
    FormatMismatch,
    clean_text,
    human_date,
    load_json,
    parse_date,
)


class SourceCollector(Collector):
    def parse(self, payload: bytes) -> list[Candidate]:
        rows = load_json(payload)
        if not isinstance(rows, list):
            raise FormatMismatch("ransomware.live: expected a JSON array")
        self.items_seen = len(rows)
        out = []
        for r in rows:
            if not isinstance(r, dict):
                continue
            victim = clean_text(r.get("victim"), 120)
            group = clean_text(r.get("group"), 60)
            when = parse_date(r.get("discovered") or r.get("attackdate"))
            if not victim or not group or not self.in_window(when):
                continue
            country = clean_text(r.get("country"), 2).upper()
            group_url = f"https://www.ransomware.live/group/{quote(group.lower())}"
            out.append(
                Candidate(
                    source=self.config.name,
                    tier=2,
                    kind="leak-site-tracker",
                    url=group_url,
                    source_title=f"ransomware.live: claim by {group}",
                    title=f"{victim} ransomware claim",
                    date_disclosed=when,
                    summary=f"The {group} ransomware group listed {victim} on its leak site around "
                    f"{human_date(when)}. This is the group's claim and has not been confirmed.",
                    victims=[
                        {
                            "name": victim,
                            "sector": "other",
                            "country_iso2": country if len(country) == 2 and country.isalpha() else None,
                        }
                    ],
                    incident_types=["ransomware"],
                    threat_actors=[
                        {
                            "name": group,
                            "aliases": [],
                            "attribution_source_url": group_url,
                            "confidence": "low",
                        }
                    ],
                    status="alleged",
                    role="corroboration",
                    match_window_days=14,
                    key=f"rl:{group}:{victim}",
                )
            )
        return out
