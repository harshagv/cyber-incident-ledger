"""HHS OCR breach portal -> C1 / C7 candidates (US healthcare).

The portal is a JavaServer Faces app with no API. We open the front page,
follow the "View HIPAA Breach Reports" link, and press the page's own
"Export as CSV" control, exactly as a browser would. Control ids are found by
their visible labels, not hard-coded, because JSF renumbers them.

Only reports of at least 1,000,000 individuals are kept. The CSV lists breaches
still under investigation (roughly the last two years).
"""

from __future__ import annotations

import csv
import io
import re

from .base import (
    Candidate,
    Collector,
    FormatMismatch,
    SourceError,
    clean_text,
    human_date,
    parse_date,
)

BASE = "https://ocrportal.hhs.gov/ocr/breach/"
PORTAL = BASE + "breach_report.jsf"
MIN_RECORDS = 1_000_000
TYPE_MAP = {
    "hacking/it incident": ["data-breach"],
    "unauthorized access/disclosure": ["data-breach"],
    "theft": ["other"],
    "loss": ["other"],
    "improper disposal": ["other"],
}


def _form(html: str) -> tuple[str, str]:
    form = re.search(r'<form id="ocrForm".*?</form>', html, re.S)
    if not form:
        raise FormatMismatch("HHS portal: ocrForm not found")
    vs = re.search(r'name="javax.faces.ViewState"[^>]*value="([^"]+)"', form.group(0))
    if not vs:
        raise FormatMismatch("HHS portal: ViewState not found")
    return form.group(0), vs.group(1)


def _control(form: str, pattern: str) -> str:
    m = re.search(r"\{'(ocrForm:j_idt\d+)':'\1'\}[^>]*>\s*" + pattern, form)
    if not m:
        raise FormatMismatch(f"HHS portal: control matching {pattern!r} not found")
    return m.group(1)


class SourceCollector(Collector):
    def fetch(self, fetcher):
        front = fetcher.get(BASE + "breach_frontpage.jsf").text
        form, vs = _form(front)
        link = _control(form, r"View HIPAA Breach Reports")
        report = fetcher.post(
            BASE + "breach_frontpage.jsf",
            files={"ocrForm": (None, "ocrForm"), link: (None, link), "javax.faces.ViewState": (None, vs)},
        )
        form, vs = _form(report.text)
        export = _control(form, r'<img[^>]*title="Export as CSV"')
        resp = fetcher.post(
            BASE + "breach_report_hip.jsf",
            files={"ocrForm": (None, "ocrForm"), export: (None, export), "javax.faces.ViewState": (None, vs)},
        )
        if "csv" not in resp.headers.get("content-type", ""):
            raise SourceError("HHS portal did not return CSV")
        return resp.content

    def parse(self, payload: bytes) -> list[Candidate]:
        text = payload.decode("utf-8-sig", "replace")
        rows = list(csv.reader(io.StringIO(text)))
        if not rows or len(rows[0]) < 7 or "Individuals Affected" not in rows[0]:
            raise FormatMismatch("HHS CSV header not recognised")
        header = rows[0]
        col = {
            name: header.index(name)
            for name in (
                "State",
                "Covered Entity Type",
                "Individuals Affected",
                "Breach Submission Date",
                "Type of Breach",
            )
        }
        self.items_seen = len(rows) - 1
        out = []
        for row in rows[1:]:
            if len(row) < len(header) - 1:
                continue
            try:
                count = int(row[col["Individuals Affected"]].replace(",", ""))
            except ValueError:
                continue
            filed = parse_date(row[col["Breach Submission Date"]])
            if count < MIN_RECORDS or not self.in_window(filed):
                continue
            entity = clean_text(row[0], 120)
            breach_type = clean_text(row[col["Type of Breach"]]).lower()
            types = []
            for part in breach_type.split(","):
                types += TYPE_MAP.get(part.strip(), [])
            types = sorted(set(types)) or ["data-breach"]
            entity_type = clean_text(row[col["Covered Entity Type"]], 60).lower()
            summary = (
                f"{entity}, a {entity_type or 'HIPAA-covered entity'}, reported a breach affecting "
                f"{count:,} people to the US health regulator (HHS OCR) on {human_date(filed)}. "
                f"The report lists the breach type as {breach_type or 'unspecified'}."
            )
            out.append(
                Candidate(
                    source=self.config.name,
                    tier=2,
                    kind="regulatory-filing",
                    url=PORTAL,
                    source_title=f"HHS OCR breach report: {entity}",
                    title=f"{entity} health data breach",
                    date_disclosed=filed,
                    summary=summary,
                    victims=[{"name": entity, "sector": "healthcare", "country_iso2": "US"}],
                    incident_types=types,
                    records_affected=count,
                    signals={"regulator": "HHS OCR"},
                    key=f"hhs:{entity}:{filed}",
                )
            )
        return out
