"""OSV.dev -> enrichment for supply-chain candidates.

For each GHSA id found by the GitHub collector, fetch the OSV record and
return its aliases (CVE, MAL- ids) and affected packages. Aliases help the
deduplicator join advisories that describe the same compromise.
"""

from __future__ import annotations

import re

from .base import Collector, FormatMismatch, SkipSource, clean_text, load_json

GHSA_RE = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
MAX_LOOKUPS = 200


class SourceCollector(Collector):
    enrichment = True

    def fetch(self, fetcher):
        ids = [i for i in sorted(set(self.context.get("ghsa_ids") or [])) if GHSA_RE.match(i)]
        if not ids:
            raise SkipSource("no advisory ids to enrich")
        return {i: fetcher.get(f"{self.config.url}/vulns/{i}").content for i in ids[:MAX_LOOKUPS]}

    def parse(self, payload: dict) -> dict:
        out = {}
        for ghsa, body in payload.items():
            rec = load_json(body)
            if not isinstance(rec, dict) or rec.get("id") != ghsa:
                raise FormatMismatch(f"OSV record for {ghsa} has unexpected shape")
            aliases = [clean_text(a, 40) for a in rec.get("aliases") or [] if isinstance(a, str)]
            pkgs = []
            for aff in rec.get("affected") or []:
                pkg = aff.get("package") or {}
                if pkg.get("name"):
                    pkgs.append(
                        {
                            "vendor": clean_text(pkg.get("ecosystem"), 40) or "unknown",
                            "product": clean_text(pkg.get("name"), 120),
                        }
                    )
            out[ghsa] = {"aliases": aliases, "packages": pkgs}
        return out
