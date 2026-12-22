"""Inclusion criteria C1-C10 (docs/INCLUSION_CRITERIA.md).

`derive` decides which criteria a record meets when it is created or merged,
using in-memory signals from the collectors. `verify` re-checks a stored entry
using only what is written in its YAML, so CI can catch hand edits that claim
a criterion the data does not support.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .products import any_widely_deployed

# C3: the agencies named in the criteria
C3_AGENCIES = {
    "cisa.gov": "CISA",
    "cyber.gov.au": "ACSC",
    "ncsc.gov.uk": "NCSC-UK",
    "cert.europa.eu": "CERT-EU",
    "enisa.europa.eu": "ENISA",
    "jpcert.or.jp": "JPCERT/CC",
}
# C6: governments (any agency on these domains) and major vendor threat-intel teams
GOVERNMENT_DOMAINS = set(C3_AGENCIES) | {
    "fbi.gov",
    "ic3.gov",
    "nsa.gov",
    "justice.gov",
    "treasury.gov",
    "state.gov",
    "whitehouse.gov",
    "defense.gov",
    "gov.uk",
    "gc.ca",
    "cyber.gc.ca",
    "bsi.bund.de",
    "cert.ssi.gouv.fr",
    "ssi.gouv.fr",
    "ncsc.nl",
    "ncsc.govt.nz",
    "nisc.go.jp",
    "europa.eu",
    "consilium.europa.eu",
    "csa.gov.sg",
    "mod.gov.au",
    "dfat.gov.au",
    "homeaffairs.gov.au",
    "cert.gov.ua",
    "ncsc.admin.ch",
}
MAJOR_VENDORS = {
    "microsoft.com",
    "mandiant.com",
    "cloud.google.com",
    "blog.google",
    "crowdstrike.com",
    "paloaltonetworks.com",
    "talosintelligence.com",
    "blog.talosintelligence.com",
    "eset.com",
    "welivesecurity.com",
    "kaspersky.com",
    "securelist.com",
    "recordedfuture.com",
    "symantec.com",
    "security.com",
    "broadcom.com",
    "secureworks.com",
    "proofpoint.com",
    "sentinelone.com",
    "trendmicro.com",
    "checkpoint.com",
    "research.checkpoint.com",
    "fortinet.com",
    "volexity.com",
    "sophos.com",
    "elastic.co",
}
C5_SECTORS = {
    "government",
    "defense",
    "healthcare",
    "energy",
    "water",
    "telecommunications",
    "transportation",
    "finance",
    "education",
}
REGULATOR_KINDS = {"regulatory-filing"}
# C9: theft of at least this much, in US dollars
C9_MIN_USD = 100_000_000
# C10: official sources from these top-level government namespaces count, as well as the
# domains listed above
GOV_SUFFIXES = (".gov", ".mil", ".gouv.fr", ".gc.ca", ".europa.eu", ".bund.de", ".admin.ch")
GOV_SECOND_LEVEL = ("gov", "govt", "gob", "gouv", "go", "gv")


def host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def on_domain(url: str, domains: set[str]) -> str | None:
    h = host(url)
    for d in domains:
        if h == d or h.endswith("." + d):
            return d
    return None


def gov_agencies(inc: dict) -> set[str]:
    """Distinct government bodies among the entry's government-advisory sources."""
    out = set()
    for s in inc.get("sources", []):
        if s.get("kind") == "government-advisory" and s.get("tier") == 1:
            d = on_domain(s["url"], GOVERNMENT_DOMAINS)
            if d:
                out.add(C3_AGENCIES.get(d, d))
    return out


def c3_sources(inc: dict) -> bool:
    return any(
        s.get("kind") == "government-advisory" and on_domain(s["url"], set(C3_AGENCIES))
        for s in inc.get("sources", [])
    )


def attributed_actor(inc: dict) -> bool:
    for a in inc.get("threat_actors", []):
        if a.get("confidence") in {"high", "medium"} and (
            government_statement(a["attribution_source_url"])
            or on_domain(a["attribution_source_url"], MAJOR_VENDORS)
        ):
            return True
    return False


def is_government_url(url: str) -> bool:
    """A source published by a government body (gov.uk, cisa.gov, gov.sg, consilium.europa.eu ...)."""
    h = host(url)
    if on_domain(url, GOVERNMENT_DOMAINS) or h.endswith(GOV_SUFFIXES):
        return True
    labels = h.split(".")
    # gov.au, gov.sg, govt.nz, go.jp, gob.mx: a government label just before a country code
    return len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in GOV_SECOND_LEVEL


# Government sites that publish companies' own filings: what is said there is the company's word
FILING_ARCHIVES = {"sec.gov"}


def government_statement(url: str) -> bool:
    """Published by a government body in its own voice (not a company filing it hosts)."""
    return is_government_url(url) and not on_domain(url, FILING_ARCHIVES)


def official(source: dict) -> bool:
    """A Tier 1 or Tier 2 source that is not news or a leak-site tracker."""
    return source.get("tier") in (1, 2) and source.get("kind") not in {"news", "leak-site-tracker"}


def c9_met(inc: dict) -> bool:
    return (
        "financial-theft" in inc.get("incident_types", [])
        and (inc.get("funds_stolen_usd") or 0) >= C9_MIN_USD
        and any(official(s) for s in inc.get("sources", []))
    )


def c10_supported(inc: dict) -> bool:
    """A government victim and an official statement from a government body."""
    return any(v.get("sector") == "government" for v in inc.get("victims", [])) and any(
        official(s) and government_statement(s["url"]) for s in inc.get("sources", [])
    )


def c2_met(inc: dict) -> bool:
    if not any_widely_deployed(inc.get("affected_products", [])):
        return False
    return any(m.get("kev") and (m.get("cvss") or 0) >= 9.0 for m in inc.get("cve_metrics", []))


def c5_target(inc: dict, signals: dict) -> bool:
    sectors = {v.get("sector") for v in inc.get("victims", [])} | set(signals.get("sectors") or [])
    return (
        bool(sectors & C5_SECTORS)
        or bool(signals.get("large_enterprise"))
        or any(s.get("kind") == "regulatory-filing" and "sec.gov" in s["url"] for s in inc["sources"])
    )


# News and trackers say that something may have happened. They never prove it.
UNOFFICIAL_KINDS = frozenset({"news", "leak-site-tracker"})


def has_official_source(inc: dict) -> bool:
    """True when something other than news or a leak-site tracker supports the entry."""
    return any(s.get("kind") not in UNOFFICIAL_KINDS for s in inc.get("sources", []))


def derive(inc: dict, signals: dict) -> set[str]:
    # C8 (landmark) and C10 (government compromise) are editorial judgements: kept when claimed
    met: set[str] = set(c for c in inc.get("criteria_met", []) if c == "C8")
    if "C10" in inc.get("criteria_met", []) and c10_supported(inc):
        met.add("C10")
    types = set(inc.get("incident_types", []))
    if (inc.get("records_affected") or 0) >= 1_000_000:
        met.add("C1")
    if c2_met(inc):
        met.add("C2")
    if c3_sources(inc) and (signals.get("active_campaign") or "C3" in inc.get("criteria_met", [])):
        met.add("C3")
    if "supply-chain" in types:
        met.add("C4")
    if (
        types & {"ransomware", "wiper"}
        and (signals.get("outage") or "C5" in inc.get("criteria_met", []))
        and c5_target(inc, signals)
    ):
        met.add("C5")
    if attributed_actor(inc) and (signals.get("nation_state") or "C6" in inc.get("criteria_met", [])):
        met.add("C6")
    if any(s.get("kind") in REGULATOR_KINDS for s in inc.get("sources", [])):
        met.add("C7")
    if c9_met(inc):
        met.add("C9")
    return met


def verify(inc: dict) -> list[str]:
    """Problems with the criteria an entry claims, judged from its stored data only."""
    problems = []
    claimed = set(inc.get("criteria_met", []))
    types = set(inc.get("incident_types", []))
    checks = {
        "C1": (inc.get("records_affected") or 0) >= 1_000_000,
        "C2": c2_met(inc),
        "C3": c3_sources(inc),
        "C4": "supply-chain" in types,
        "C5": bool(types & {"ransomware", "wiper"}),
        "C6": bool(inc.get("threat_actors")) and attributed_actor(inc),
        "C7": any(
            s.get("kind") in REGULATOR_KINDS or s.get("kind") == "victim-statement"
            for s in inc.get("sources", [])
        ),
        "C8": True,
        "C9": c9_met(inc),
        "C10": c10_supported(inc),
    }
    for c in sorted(claimed):
        if not checks.get(c, False):
            problems.append(f"claims {c} but its data does not support it")
    return problems
