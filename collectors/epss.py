"""FIRST EPSS API -> exploit-probability enrichment.

Runs after the primary collectors, for every CVE they found (context["cves"]).
Returns {cve_id: {"epss": float, "epss_percentile": float}}.
"""

from __future__ import annotations

from .base import Collector, FormatMismatch, SkipSource, chunked, load_json

BATCH = 100


class SourceCollector(Collector):
    enrichment = True

    def fetch(self, fetcher):
        cves = sorted(set(self.context.get("cves") or []))
        if not cves:
            raise SkipSource("no CVEs to enrich")
        pages = []
        for batch in chunked(cves, BATCH):
            pages.append(fetcher.get(self.config.url, params={"cve": ",".join(batch)}).content)
        return pages

    def parse(self, payload) -> dict:
        pages = payload if isinstance(payload, list) else [payload]
        out = {}
        for body in pages:
            data = load_json(body)
            if not isinstance(data, dict) or data.get("status") != "OK":
                raise FormatMismatch("EPSS response missing status=OK")
            for row in data.get("data", []):
                try:
                    out[row["cve"].upper()] = {
                        "epss": round(float(row["epss"]), 5),
                        "epss_percentile": round(float(row["percentile"]), 5),
                    }
                except (KeyError, ValueError, TypeError):
                    continue
        return out
