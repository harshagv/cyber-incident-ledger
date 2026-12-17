"""VERIS Community Database -> corroboration for C1 breaches.

Downloads the joined dataset (one zip, ~6 MB compressed) and keeps incidents
with at least 1,000,000 records whose incident year falls in the window. VCDB
is coded from public reports weeks after disclosure, so its dates are not used
as disclosure dates: these candidates only add a source, a record count and
sector/country details to an entry that already exists (400-day match window).
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from datetime import date

from .base import Candidate, Collector, FormatMismatch, SourceError, clean_text
from .sectors import sector_from_naics

ZIP_URL = "https://raw.githubusercontent.com/vz-risk/VCDB/master/data/joined/vcdb.json.zip"
MAX_UNZIPPED = 200_000_000
MIN_RECORDS = 1_000_000
ID_RE = re.compile(r"^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$", re.I)


def read_zip(payload: bytes) -> list:
    try:
        zf = zipfile.ZipFile(io.BytesIO(payload))
    except zipfile.BadZipFile as exc:
        raise FormatMismatch("VCDB: not a zip file") from exc
    members = [i for i in zf.infolist() if i.filename.endswith(".json") and "/" not in i.filename]
    if len(members) != 1:
        raise FormatMismatch(f"VCDB: expected one JSON member, found {len(members)}")
    if members[0].file_size > MAX_UNZIPPED:
        raise SourceError("VCDB: uncompressed size over cap")
    with zf.open(members[0]) as fh:
        raw = fh.read(MAX_UNZIPPED + 1)
    if len(raw) > MAX_UNZIPPED:
        raise SourceError("VCDB: uncompressed size over cap")
    data = json.loads(raw)
    if not isinstance(data, list):
        raise FormatMismatch("VCDB: expected a JSON array")
    return data


class SourceCollector(Collector):
    def fetch(self, fetcher):
        return fetcher.get(ZIP_URL, max_bytes=30_000_000).content

    def parse(self, payload) -> list[Candidate]:
        data = payload if isinstance(payload, list) else read_zip(payload)
        self.items_seen = len(data)
        out = []
        for inc in data:
            plus = inc.get("plus") or {}
            if plus.get("analysis_status") == "Ineligible":
                continue
            total = ((inc.get("attribute") or {}).get("confidentiality") or {}).get("data_total")
            if not isinstance(total, int) or total < MIN_RECORDS:
                continue
            tl = (inc.get("timeline") or {}).get("incident") or {}
            year = tl.get("year")
            if not isinstance(year, int) or year < self.since.year or year > self.now.year:
                continue
            month, day = tl.get("month"), tl.get("day")
            occurred = (
                f"{year:04d}-{month:02d}-{day:02d}"
                if isinstance(month, int) and isinstance(day, int)
                else f"{year:04d}-{month:02d}"
                if isinstance(month, int)
                else f"{year:04d}"
            )
            # Files are named by plus.master_id; incident_id is shared by unrelated records.
            inc_id = str(plus.get("master_id") or inc.get("incident_id", ""))
            if not ID_RE.match(inc_id):
                continue
            victim = inc.get("victim") or {}
            name = clean_text(victim.get("victim_id"), 120)
            if not name:
                continue
            country = (victim.get("country") or [None])[0]
            approx = date(year, month if isinstance(month, int) else 1, day if isinstance(day, int) else 1)
            out.append(
                Candidate(
                    source=self.config.name,
                    tier=2,
                    kind="breach-dataset",
                    url=f"https://github.com/vz-risk/VCDB/blob/master/data/json/validated/{inc_id}.json",
                    source_title=f"VCDB incident {inc_id[:8].lower()}: {name}",
                    title=f"{name} data breach",
                    date_disclosed=approx,
                    date_occurred=occurred,
                    date_precision="day"
                    if isinstance(day, int)
                    else "month"
                    if isinstance(month, int)
                    else "year",
                    summary=f"The VERIS Community Database records a breach at {name} involving "
                    f"{total:,} records.",
                    victims=[
                        {
                            "name": name,
                            "sector": sector_from_naics(victim.get("industry")),
                            "country_iso2": country
                            if isinstance(country, str) and re.fullmatch(r"[A-Z]{2}", country)
                            else None,
                        }
                    ],
                    incident_types=["data-breach"],
                    records_affected=total,
                    status="alleged",
                    role="corroboration",
                    match_window_days=400,
                    key=f"vcdb:{inc_id}",
                )
            )
        return out
