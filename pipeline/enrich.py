"""Apply enrichment (NVD, EPSS, OSV, MITRE ATT&CK) to candidate records."""

from __future__ import annotations

import re

from collectors.base import CVE_RE

from .criteria import GOVERNMENT_DOMAINS, MAJOR_VENDORS, on_domain
from .normalise import Record

# ATT&CK aliases that are ordinary words and would match unrelated text
AMBIGUOUS_ALIASES = {
    "snake",
    "equation",
    "patchwork",
    "gold",
    "lead",
    "carbon",
    "copper",
    "iron",
    "silence",
    "cobalt",
    "darkhotel",
    "machete",
    "magic",
    "mustang",
    "naikon",
    "pirate",
    "the dukes",
    "sea turtle",
    "wizard",
    "scarlet",
    "ember",
    "pioneer",
    "storm",
    "comment crew",
    "turbine",
}


def apply_cve_metrics(records: list[Record], nvd: dict | None, epss: dict | None) -> None:
    for rec in records:
        inc = rec.incident
        if not inc.get("cves"):
            continue
        metrics = {m["id"]: m for m in inc.get("cve_metrics", [])}
        for cve in inc["cves"]:
            m = metrics.setdefault(cve, {"id": cve})
            if nvd and cve in nvd:
                for k in ("cvss", "cvss_version"):
                    if m.get(k) is None and nvd[cve].get(k) is not None:
                        m[k] = nvd[cve][k]
            if epss and cve in epss:
                m.update({k: v for k, v in epss[cve].items() if m.get(k) is None})
        inc["cve_metrics"] = [metrics[k] for k in sorted(metrics)]


def apply_osv(records: list[Record], osv: dict | None) -> None:
    if not osv:
        return
    for rec in records:
        ghsa = rec.signals.get("ghsa")
        info = osv.get(ghsa) if ghsa else None
        if not info:
            continue
        inc = rec.incident
        for alias in info["aliases"]:
            if CVE_RE.fullmatch(alias) and alias.upper() not in inc["cves"]:
                inc["cves"].append(alias.upper())
        products = inc.setdefault("affected_products", [])
        have = {(p["vendor"].lower(), p["product"].lower()) for p in products}
        for p in info["packages"]:
            if (p["vendor"].lower(), p["product"].lower()) not in have and len(products) < 50:
                products.append(p)
        rec.signals["aliases"] = info["aliases"]


def _actor_patterns(actors: list[dict]) -> list[tuple[re.Pattern, dict]]:
    pats = []
    for a in actors:
        names = [a["name"], *a["aliases"]]
        for n in names:
            if len(n) < 4 or n.lower() in AMBIGUOUS_ALIASES:
                continue
            pats.append((re.compile(r"(?<![\w-])" + re.escape(n) + r"(?![\w-])"), a))
    return pats


def match_actors(records: list[Record], mitre: dict | None) -> None:
    """Recognise ATT&CK group names in advisory text and record them as threat actors."""
    if not mitre:
        return
    pats = _actor_patterns(mitre["actors"])
    for rec in records:
        text = rec.signals.get("match_text")
        if not text:
            continue
        inc = rec.incident
        src_url = inc["sources"][0]["url"] if inc["sources"] else None
        authoritative = bool(src_url and on_domain(src_url, GOVERNMENT_DOMAINS | MAJOR_VENDORS))
        found = {}
        for rx, a in pats:
            if a["name"] not in found and rx.search(text):
                found[a["name"]] = a
        if not found:
            continue
        existing = {t["name"].lower() for t in inc["threat_actors"]}
        for a in list(found.values())[:5]:
            if a["name"].lower() in existing:
                continue
            inc["threat_actors"].append(
                {
                    "name": a["name"],
                    "aliases": [x for x in a["aliases"] if len(x) <= 80][:15],
                    "attribution_source_url": src_url if authoritative else a["url"],
                    "confidence": "high" if authoritative else "low",
                }
            )
        # a named group replaces the generic "<nation> state-sponsored actors" placeholder
        if any(t["name"] in found for t in inc["threat_actors"]):
            inc["threat_actors"] = [
                t for t in inc["threat_actors"] if not t["name"].endswith("state-sponsored actors")
            ]
