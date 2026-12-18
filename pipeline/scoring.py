"""Severity scoring function (docs/INCLUSION_CRITERIA.md section 4)."""

from __future__ import annotations

from .criteria import gov_agencies
from .products import any_widely_deployed

CRITICAL_SECTORS = {
    "government",
    "defense",
    "healthcare",
    "energy",
    "water",
    "telecommunications",
    "transportation",
    "finance",
}
LEVELS = ((8, "critical"), (4, "high"))


def score(inc: dict) -> tuple[int, list[tuple[str, int]]]:
    parts: list[tuple[str, int]] = []
    add = parts.append
    criteria = set(inc.get("criteria_met", []))
    types = set(inc.get("incident_types", []))
    metrics = inc.get("cve_metrics", [])

    records = inc.get("records_affected") or 0
    if records >= 100_000_000:
        add(("records >= 100M", 4))
    elif records >= 10_000_000:
        add(("records >= 10M", 3))
    elif records >= 1_000_000:
        add(("records >= 1M", 2))

    stolen = inc.get("funds_stolen_usd") or 0
    if stolen >= 1_000_000_000:
        add(("funds stolen >= US$1B", 3))
    elif stolen >= 100_000_000:
        add(("funds stolen >= US$100M", 2))

    cvss = max((m.get("cvss") or 0 for m in metrics), default=0)
    if cvss >= 9.0:
        add(("CVSS >= 9.0", 2))
    elif cvss >= 7.0:
        add(("CVSS >= 7.0", 1))
    if any(m.get("kev") for m in metrics):
        add(("in CISA KEV", 1))
    if max((m.get("epss") or 0 for m in metrics), default=0) >= 0.5:
        add(("EPSS >= 0.5", 1))
    if any(m.get("kev_ransomware_use") == "Known" for m in metrics):
        add(("KEV known ransomware use", 1))
    if any_widely_deployed(inc.get("affected_products", [])):
        add(("widely deployed product", 1))

    if "C4" in criteria:
        add(("supply-chain compromise", 3))
    if "C5" in criteria:
        add(("destructive outage at a C5 target", 3))
    if "wiper" in types:
        add(("wiper", 1))
    if "C6" in criteria:
        conf = {a.get("confidence") for a in inc.get("threat_actors", [])}
        if "high" in conf:
            add(("nation-state attribution (high)", 2))
        elif "medium" in conf:
            add(("nation-state attribution (medium)", 1))

    victims = inc.get("victims", [])
    if any(v.get("sector") in CRITICAL_SECTORS for v in victims):
        add(("critical-sector victim", 1))
    if len(victims) >= 10 or any(v.get("sector") == "multiple" for v in victims):
        add(("breadth", 1))
    if len(gov_agencies(inc)) >= 2:
        add(("two or more government agencies", 1))

    status = inc.get("status")
    if status == "alleged":
        add(("status alleged", -1))
    elif status == "disputed":
        add(("status disputed", -2))
    return sum(p for _, p in parts), parts


def severity(inc: dict) -> str:
    total, _ = score(inc)
    level = next((name for threshold, name in LEVELS if total >= threshold), "notable")
    if "C8" in inc.get("criteria_met", []) and level == "notable":
        level = "high"
    return level
