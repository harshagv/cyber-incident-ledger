"""GitHub Advisory Database -> C4 supply-chain candidates.

We ask for reviewed advisories with CWE-506 (embedded malicious code). Those
include thousands of typosquats with no real users, which C4 excludes. The
filter we apply: the advisory must carry a CVE. GitHub assigns CVEs to
malicious-code advisories when a legitimate, used package or action was
compromised (xz-utils, tj-actions/changed-files, the 2025 npm account
takeovers), not for throwaway typosquats.
"""

from __future__ import annotations

import re

from .base import (
    Candidate,
    Collector,
    FormatMismatch,
    clean_text,
    human_date,
    load_json,
    parse_date,
    safe_url,
)

MAX_PAGES = 20


class SourceCollector(Collector):
    def extra_headers(self) -> dict:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token = self.env.get(self.config.key_env or "")
        if token:
            h["Authorization"] = f"Bearer {token}"
        return h

    def fetch(self, fetcher):
        pages = []
        params = {
            "type": "reviewed",
            "cwes": "506",
            "per_page": 100,
            "published": f">={self.since.isoformat()}",
        }
        url = self.config.url
        for _ in range(MAX_PAGES):
            resp = fetcher.get(url, params=params)
            pages.append(resp.content)
            nxt = resp.links.get("next", {}).get("url")
            if not nxt or not nxt.startswith("https://api.github.com/"):
                break
            url, params = nxt, None
        return pages

    def parse(self, payload) -> list[Candidate]:
        pages = payload if isinstance(payload, list) else [payload]
        out, seen = [], 0
        for body in pages:
            items = load_json(body)
            if not isinstance(items, list):
                raise FormatMismatch("GitHub advisories: expected a JSON array")
            for adv in items:
                seen += 1
                cve = str(adv.get("cve_id") or "").upper()
                published = parse_date(adv.get("published_at"))
                if not cve.startswith("CVE-") or not self.in_window(published):
                    continue
                if adv.get("withdrawn_at"):
                    continue
                url = safe_url(adv.get("html_url"))
                if not url:
                    continue
                pkgs = []
                for v in adv.get("vulnerabilities") or []:
                    pkg = v.get("package") or {}
                    name = clean_text(pkg.get("name"), 120)
                    eco = clean_text(pkg.get("ecosystem"), 40)
                    if name and {"vendor": eco or "unknown", "product": name} not in pkgs:
                        pkgs.append({"vendor": eco or "unknown", "product": name})
                ghsa = clean_text(adv.get("ghsa_id"), 40)
                headline = clean_text(adv.get("summary"), 120)
                pkg_names = ", ".join(p["product"] for p in pkgs[:3]) or "a package"
                eco = pkgs[0]["vendor"] if pkgs else "a package registry"
                cvss = (adv.get("cvss") or {}).get("score")
                summary = (
                    f"GitHub's advisory database recorded malicious code inserted into "
                    f"{pkg_names} on {eco} ({cve}), published {human_date(published)}. "
                    f"Anyone who installed the affected versions should treat the host and "
                    f"its credentials as compromised."
                )
                out.append(
                    Candidate(
                        source=self.config.name,
                        tier=1,
                        kind="vulnerability-database",
                        url=url,
                        source_title=f"{ghsa}: {headline}",
                        title=headline
                        if re.search(r"compromis|malicious|malware|backdoor", headline, re.I)
                        else f"Supply-chain compromise: {headline}",
                        date_disclosed=published,
                        summary=summary,
                        affected_products=pkgs[:20],
                        incident_types=["supply-chain", "malware"],
                        cves=[cve],
                        cve_metrics={cve: {"id": cve, "cvss": float(cvss), "cvss_version": "3.1"}}
                        if isinstance(cvss, (int, float)) and cvss
                        else {},
                        signals={"supply_chain": True, "ghsa": ghsa},
                        key=f"ghsa:{ghsa}",
                    )
                )
        self.items_seen = seen
        return out
