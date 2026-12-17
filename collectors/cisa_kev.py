"""CISA Known Exploited Vulnerabilities catalog -> C2 candidates.

One candidate per KEV entry added within the lookback window. Entries added on
the same day for the same vendor and product are grouped into one candidate
(vendors often ship chained CVEs together). CVSS comes later from NVD; the
criteria module decides whether C2 is actually met.
"""

from __future__ import annotations

from collections import defaultdict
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

KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


class SourceCollector(Collector):
    def parse(self, payload: bytes) -> list[Candidate]:
        data = load_json(payload)
        vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(vulns, list) or "catalogVersion" not in data:
            raise FormatMismatch("KEV JSON missing catalogVersion/vulnerabilities")
        self.items_seen = len(vulns)

        groups: dict[tuple, list[dict]] = defaultdict(list)
        for v in vulns:
            added = parse_date(v.get("dateAdded"))
            if not self.in_window(added):
                continue
            key = (added, clean_text(v.get("vendorProject")).lower(), clean_text(v.get("product")).lower())
            groups[key].append(v)

        out = []
        for (added, _vendor, _product), items in sorted(groups.items()):
            items.sort(key=lambda v: v.get("cveID", ""))
            first = items[0]
            vendor = clean_text(first.get("vendorProject"), 80)
            product = clean_text(first.get("product"), 120)
            cves = [v["cveID"].upper() for v in items if str(v.get("cveID", "")).startswith("CVE-")]
            if not cves:
                continue
            ransomware = any(v.get("knownRansomwareCampaignUse") == "Known" for v in items)
            name = clean_text(first.get("vulnerabilityName"), 110)
            if len(items) == 1:
                title = f"Exploited {name} ({cves[0]})"
            else:
                title = f"Exploited {vendor} {product} vulnerabilities ({', '.join(cves[:3])}" + (
                    ", …)" if len(cves) > 3 else ")"
                )
            cve_phrase = cves[0] if len(cves) == 1 else f"{len(cves)} vulnerabilities ({', '.join(cves[:3])})"
            summary = (
                f"CISA added {cve_phrase} in {vendor} {product} to its Known Exploited "
                f"Vulnerabilities catalog on {human_date(added)}, citing evidence of active "
                f"exploitation." + (" CISA lists known use in ransomware campaigns." if ransomware else "")
            )
            metrics = {
                c: {
                    "id": c,
                    "kev": True,
                    "kev_date_added": added.isoformat(),
                    "kev_ransomware_use": "Known"
                    if v.get("knownRansomwareCampaignUse") == "Known"
                    else "Unknown",
                }
                for v in items
                for c in [v["cveID"].upper()]
            }
            types = ["exploited-vulnerability"]
            if ransomware:
                types.append("ransomware")
            out.append(
                Candidate(
                    source=self.config.name,
                    tier=1,
                    kind="vulnerability-database",
                    url=f"{KEV_PAGE}?search={quote(cves[0])}",
                    source_title=f"CISA KEV: {', '.join(cves[:5])}",
                    title=title,
                    date_disclosed=added,
                    summary=summary,
                    affected_products=[{"vendor": vendor, "product": product}],
                    incident_types=types,
                    cves=cves,
                    cve_metrics=metrics,
                    extra_sources=[
                        {
                            "name": f"NVD: {c}",
                            "url": f"https://nvd.nist.gov/vuln/detail/{c}",
                            "tier": 1,
                            "kind": "vulnerability-database",
                        }
                        for c in cves[:3]
                    ],
                    signals={"kev": True},
                    key="kev:" + "+".join(cves),
                )
            )
        return out
