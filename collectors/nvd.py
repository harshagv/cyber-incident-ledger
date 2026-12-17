"""NVD CVE API 2.0 -> CVSS enrichment for KEV CVEs.

Uses the hasKev + kevStartDate/kevEndDate filters so a 24-month backfill takes a
handful of requests instead of one per CVE. Windows are 90 days (the API limit
for date ranges is 120). Returns {cve_id: {"cvss": float, "cvss_version": str}}.
"""

from __future__ import annotations

from datetime import timedelta

from .base import Collector, FormatMismatch, load_json

PAGE = 2000
PREFERENCE = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")


def best_cvss(metrics: dict) -> tuple[float | None, str | None]:
    """Highest-version CVSS available; within a version prefer the Primary (NVD) score."""
    for key in PREFERENCE:
        rows = metrics.get(key) or []
        if not rows:
            continue
        rows = sorted(rows, key=lambda r: r.get("type") != "Primary")
        data = rows[0].get("cvssData") or {}
        score = data.get("baseScore")
        if isinstance(score, (int, float)) and 0 <= score <= 10:
            return float(score), str(data.get("version"))
    return None, None


class SourceCollector(Collector):
    enrichment = True

    def extra_headers(self) -> dict:
        key = self.env.get(self.config.key_env or "")
        return {"apiKey": key} if key else {}

    def fetch(self, fetcher):
        if self.env.get(self.config.key_env or ""):
            fetcher.limiter.requests = 50  # documented keyed limit: 50 / 30 s
        pages = []
        start = self.since
        end_all = self.now.date()
        while start <= end_all:
            end = min(start + timedelta(days=90), end_all + timedelta(days=1))
            index = 0
            while True:
                params = {
                    "hasKev": "",
                    "resultsPerPage": PAGE,
                    "startIndex": index,
                    "kevStartDate": f"{start.isoformat()}T00:00:00.000Z",
                    "kevEndDate": f"{end.isoformat()}T00:00:00.000Z",
                }
                body = fetcher.get(self.config.url, params=params).content
                page = load_json(body)
                pages.append(page)
                total = int(page.get("totalResults", 0))
                index += PAGE
                if index >= total:
                    break
            start = end + timedelta(days=1)
        return pages

    def parse(self, payload) -> dict:
        pages = payload if isinstance(payload, list) else [load_json(payload)]
        out: dict[str, dict] = {}
        for page in pages:
            if isinstance(page, (bytes, str)):
                page = load_json(page)
            if page.get("format") != "NVD_CVE":
                raise FormatMismatch("NVD response missing format=NVD_CVE")
            for item in page.get("vulnerabilities", []):
                cve = item.get("cve") or {}
                cid = str(cve.get("id", "")).upper()
                if not cid.startswith("CVE-"):
                    continue
                score, version = best_cvss(cve.get("metrics") or {})
                out[cid] = {"cvss": score, "cvss_version": version}
        return out
