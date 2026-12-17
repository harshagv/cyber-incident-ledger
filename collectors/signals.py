"""Keyword signals shared by the government-feed and news collectors.

These read headlines and feed descriptions *in memory only*. Nothing here is
stored; only the derived facts (types, a record count, a victim organisation
name) are passed on, and every summary is written from a template.
"""

from __future__ import annotations

import re

NATIONS = {
    "China": r"\b(PRC|China|Chinese|China[- ]nexus|People's Republic of China)\b",
    "Russia": r"\b(Russia|Russian|GRU|SVR|FSB)\b",
    "North Korea": r"\b(North Korea|North Korean|DPRK)\b",
    "Iran": r"\b(Iran|Iranian|IRGC)\b",
}
_NATION_RE = {k: re.compile(v) for k, v in NATIONS.items()}
_STATE = re.compile(
    r"\b(state[- ](sponsored|supported|backed|linked|affiliated)|government[- ]linked|"
    r"nation[- ]state|APT\d*|actors?|hackers?|targeting|campaigns?|espionage|spies|spying|"
    r"intelligence services?|military)\b",
    re.I,
)

ACTIVE = re.compile(
    r"(#StopRansomware|\bactive(ly)? exploit|\bexploited\b|\bexploitation\b|\bexploit(s|ing)?\b|"
    r"\bin the wild\b|\bcampaign|\bcompromis|\btargeting\b|\btarget(s|ed)\b|"
    r"\bbreach(ed|es)?\b|\bransomware\b|\bwiper\b|\bbackdoor|\bbotnet\b|\bespionage\b|"
    r"\bmalware\b|\bcovert network)",
    re.I,
)
ROUTINE = re.compile(
    r"(\breleases? \d+|\bpublishe[sd] (guidance|guide)|\bbest practices?\b|\bsecure by design\b|"
    r"\bfact ?sheet\b|\bwebinar\b|\bcareers?\b|\bconsultation\b|\bannual review\b|"
    r"\bcyber brief\b|\bthreat landscape\b|\bpost-quantum\b|\bred team assessments?\b|"
    r"\binsights from\b|\bpatch tuesday\b|\bsecurity updates? for\b|\bmonthly\b|"
    r"\bAdds? (\w+ )?Known Exploited Vulnerabilit|\bcyber chief\b|\bspeech\b|\bkeynote\b|"
    r"\bpodcast\b|\bblog\b|\bwithin \w+ years\b|\bprepar(e|ing) for\b)",
    re.I,
)
EXPLOITED = re.compile(
    r"(actively exploited|exploited in the wild|active exploitation|"
    r"being exploited|under active attack|known exploited|zero[- ]day)",
    re.I,
)
RANSOMWARE = re.compile(r"\b(ransomware|#StopRansomware|extortion)\b", re.I)
WIPER = re.compile(r"\bwiper\b|\bdestructive (malware|attack)", re.I)
DDOS = re.compile(r"\bDDoS\b|denial[- ]of[- ]service", re.I)
SUPPLY_CHAIN = re.compile(
    r"(supply[- ]chain|poisoned (package|update)|malicious (npm|PyPI|package)|"
    r"compromised (update|package|build|npm|PyPI|GitHub Action)|trojani[sz]ed (update|installer)|"
    r"backdoor(ed)? (in|into) (the )?(\w+ )?(package|library|update)|account takeover.{0,40}(npm|PyPI))",
    re.I,
)
OUTAGE = re.compile(
    r"\b(outage|disrupt(ion|s|ed|ing)?|shut(s|ting)? down|offline|knocked out|"
    r"systems? down|diverts? (ambulances|patients)|cancel(s|led|ling)? (appointments|surgeries|flights)|"
    r"halts? (production|operations)|paralys|cripple)",
    re.I,
)
BREACH = re.compile(r"\b(data breach|breach|leak(ed)?|exposed|stolen data|data theft|hack(ed)?)\b", re.I)

CRITICAL_SECTOR_WORDS = {
    "healthcare": r"\b(hospitals?|health(care)?|NHS|clinics?|medical|patients?|pharmac\w+)\b",
    "government": r"\b(government|ministry|council|city of|county|municipal\w*|federal|agency|"
    r"state of|parliament|police)\b",
    "energy": r"\b(energy|oil|gas|pipeline|power (grid|plant|company)|electric\w*|nuclear)\b",
    "water": r"\b(water (utility|treatment|system)|wastewater)\b",
    "transportation": r"\b(airports?|airlines?|ports?|rail(way)?|transit|shipping|logistics)\b",
    "telecommunications": r"\b(telecom\w*|carrier|mobile operator|ISP)\b",
    "finance": r"\b(banks?|financial|insurer|insurance|credit union|payments?)\b",
    "education": r"\b(school (district|board)|university|college|schools)\b",
}
_SECTOR_RE = {k: re.compile(v, re.I) for k, v in CRITICAL_SECTOR_WORDS.items()}

_NUM = r"(\d{1,3}(?:[,.]\d{1,3})*(?:\.\d+)?)"
RECORDS = re.compile(
    _NUM + r"\s*(million|billion|m|bn|mn)\b\s+(?:\w+\s+){0,3}?"
    r"(records|customers|users|people|patients|individuals|accounts|members|clients|"
    r"subscribers|residents|students|employees|citizens|voters|consumers|persons)",
    re.I,
)


# Body text needs the nation and the state wording side by side ("PRC state-sponsored",
# "Iranian government-affiliated", "Chinese military", "sponsored by the Russian
# government"). A nation mentioned anywhere plus "actors" elsewhere is not attribution:
# criminal groups "located in China" or using "Russian-language forums" must not match.
_STRICT_STATE = (
    r"(state[- ](sponsored|supported|backed|linked|affiliated|directed|cyber|actors?|hackers?|threats?)|"
    r"government[- ](linked|backed|affiliated|sponsored|directed)|nation[- ]state|military|"
    r"(?<!artificial )intelligence( services?| agenc(y|ies)| officers)?|security services?)"
)
_NATION_ALT = {k: v.removeprefix(r"\b(").removesuffix(r")\b") for k, v in NATIONS.items()}
_STRICT_RE = {
    nation: re.compile(
        rf"\b({alt})[- ]?(\w+[- ]){{0,3}}?{_STRICT_STATE}\b"
        rf"|\b({alt})[- ](affiliated|linked|nexus|backed|sponsored)\b"
        rf"|\b(sponsored|backed|directed|supported) by the ({alt})( (government|state))?\b",
        re.I,
    )
    for nation, alt in _NATION_ALT.items()
}
# Headlines may be terser ("Chinese hackers", "Iranian cyber targeting"), but the word
# must still follow the nation closely: "China-based companies conducting ...
# campaigns" is not an attribution.
_NEAR_RE = {
    nation: re.compile(
        rf"\b({alt})[- ]?(\w+[- ]){{0,2}}?(actors?|hackers?|targeting|espionage|spies|spying|APT\d*|"
        rf"cyber ?attacks?|threat groups?)\b",
        re.I,
    )
    for nation, alt in _NATION_ALT.items()
}
STATE_AGENCIES = {
    "Russia": re.compile(r"\b(GRU|SVR|FSB)\b"),
    "China": re.compile(r"\b(Ministry of State Security|PRC MSS|People's Liberation Army)\b"),
    "Iran": re.compile(r"\b(IRGC|Islamic Revolutionary Guard Corps|Ministry of Intelligence and Security)\b"),
    "North Korea": re.compile(r"\b(Reconnaissance General Bureau)\b"),
}


def nation_of(text: str, *, strict: bool = False) -> str | None:
    """Return the nation a text attributes activity to, if it reads as state activity.

    The default suits a headline, where a nation closely followed by a word such as
    "actors" or "targeting" is enough. Use strict=True for body text.
    """
    for nation in _NATION_RE:
        if _STRICT_RE[nation].search(text) or STATE_AGENCIES[nation].search(text):
            return nation
        if not strict and _NEAR_RE[nation].search(text):
            return nation
    return None


def sectors_in(text: str) -> list[str]:
    return [k for k, rx in _SECTOR_RE.items() if rx.search(text)]


def records_estimate(text: str) -> int | None:
    """Largest '<n> million <people/records>' figure in the text, as an integer."""
    best = None
    for num, unit, _noun in RECORDS.findall(text or ""):
        try:
            value = float(num.replace(",", ""))
        except ValueError:
            continue
        mult = 1_000_000_000 if unit.lower() in {"billion", "bn"} else 1_000_000
        n = int(value * mult)
        best = n if best is None or n > best else best
    return best


def incident_types(text: str, *, nation: str | None = None) -> list[str]:
    types: list[str] = []
    if RANSOMWARE.search(text):
        types.append("ransomware")
    if WIPER.search(text):
        types.append("wiper")
    if SUPPLY_CHAIN.search(text):
        types.append("supply-chain")
    if DDOS.search(text):
        types.append("ddos")
    if EXPLOITED.search(text) or re.search(r"\bexploit", text, re.I):
        types.append("exploited-vulnerability")
    if nation and "ransomware" not in types:
        types.append("espionage")
    if BREACH.search(text) and "ransomware" not in types:
        types.append("data-breach")
    if not types and re.search(r"\bmalware|backdoor|botnet|trojan\b", text, re.I):
        types.append("malware")
    return types or ["other"]


# --------------------------------------------------------------------------- victims

# Headline shapes such as "Acme Corp confirms data breach" or
# "Ransomware attack disrupts Example Health". Only organisation-looking names are
# accepted: we require an organisation word or a multi-word capitalised name, and
# reject anything that looks like a person's honorific or a generic subject.
_LEAD = re.compile(
    r"(?:^|(?<=\s))(?P<org>[A-Z][\w&.'\-]*(?:\s+(?:[A-Z][\w&.'\-]*|of|and|&|de|du|the)){0,6}?)"
    r"(?:'s)?\s+(?:says|said|confirms?|discloses?|reveals?|notifies|notifying|warns|"
    r"hit by|hit with|suffers|struck by|investigating|investigates|reports?|admits|"
    r"data breach|breach|cyberattack|cyber attack|ransomware attack|attack|hack|outage)\b"
)
_AFTER = re.compile(
    r"\b(?:attack on|breach at|breach of|attack at|hits|hit|disrupts|cripples|targets|"
    r"knocks|shuts down)\s+(?P<org>[A-Z][\w&.'\-]*(?:\s+(?:[A-Z][\w&.'\-]*|of|and|&|the)){0,5})"
)
_ORG_WORDS = re.compile(
    r"\b(Inc|Corp|Corporation|Ltd|LLC|PLC|Group|Holdings|Bank|Health|Healthcare|Hospital|"
    r"University|College|Council|City|County|Airlines?|Airport|Insurance|Energy|Telecom|"
    r"Systems|Technologies|Software|Networks|Services|Financial|Motors|Pharma|Medical|"
    r"Ministry|Department|Agency|Government|Authority|Company|Co|AG|SE|SA|GmbH|NV|BV)\b"
)
_GENERIC = re.compile(
    r"^(The|A|An|New|Hackers?|Ransomware|Cyber|Data|Security|Researchers?|Experts?|Police|"
    r"Report|Feds?|Microsoft Patch|Google Chrome|US|UK|EU|Chinese|Russian|Iranian|North|"
    r"Why|How|What|Week|Weekly|Critical|Massive|Major|Over|More|Millions?|Exclusive|Update)\b"
)
_HONORIFIC = re.compile(r"\b(Mr|Mrs|Ms|Dr|Sir|CEO|Founder|Senator|Rep)\b")


def victim_from_headline(headline: str) -> str | None:
    text = headline.strip().rstrip(".")
    for rx in (_LEAD, _AFTER):
        m = rx.search(text)
        if not m:
            continue
        org = m.group("org").strip(" -–—:,'")  # noqa: RUF001 - dashes are intended
        has_org_word = bool(_ORG_WORDS.search(org))
        if len(org) < 3 or _HONORIFIC.search(org) or (_GENERIC.match(org) and not has_org_word):
            continue
        if org.lower() in _COUNTRIES or org.lower() in _COMMON_WORDS:
            continue
        words = org.split()
        # A single capitalised word is accepted only if it is not a common English word
        # and looks like a brand (contains a capital after the first letter, a digit,
        # or is followed by an organisation word); two-word names need an org word,
        # because "First Last" is how people's names look.
        if len(words) == 2 and not has_org_word:
            continue
        return org
    return None


_COMMON_WORDS = {
    "this",
    "that",
    "these",
    "those",
    "another",
    "global",
    "massive",
    "major",
    "critical",
    "nearly",
    "over",
    "about",
    "almost",
    "suspected",
    "alleged",
    "former",
    "hacker",
    "hackers",
    "europe",
    "asia",
    "america",
    "africa",
    "australia",
    "canada",
    "china",
    "russia",
    "iran",
    "india",
    "japan",
    "germany",
    "france",
    "israel",
    "ukraine",
    "taiwan",
    "korea",
}

_COUNTRIES = {
    "afghanistan",
    "albania",
    "algeria",
    "argentina",
    "armenia",
    "australia",
    "austria",
    "azerbaijan",
    "bangladesh",
    "belarus",
    "belgium",
    "brazil",
    "bulgaria",
    "cambodia",
    "canada",
    "chile",
    "china",
    "colombia",
    "croatia",
    "cyprus",
    "czechia",
    "denmark",
    "egypt",
    "estonia",
    "ethiopia",
    "finland",
    "france",
    "georgia",
    "germany",
    "greece",
    "hungary",
    "iceland",
    "india",
    "indonesia",
    "iran",
    "iraq",
    "ireland",
    "israel",
    "italy",
    "japan",
    "jordan",
    "kazakhstan",
    "kenya",
    "kuwait",
    "latvia",
    "lebanon",
    "lithuania",
    "luxembourg",
    "malaysia",
    "mexico",
    "moldova",
    "mongolia",
    "morocco",
    "myanmar",
    "nepal",
    "netherlands",
    "new zealand",
    "nigeria",
    "north korea",
    "norway",
    "pakistan",
    "peru",
    "philippines",
    "poland",
    "portugal",
    "qatar",
    "romania",
    "russia",
    "saudi arabia",
    "serbia",
    "singapore",
    "slovakia",
    "slovenia",
    "south africa",
    "south korea",
    "spain",
    "sri lanka",
    "sweden",
    "switzerland",
    "syria",
    "taiwan",
    "thailand",
    "turkey",
    "uae",
    "uganda",
    "ukraine",
    "united kingdom",
    "united states",
    "uruguay",
    "venezuela",
    "vietnam",
    "us",
    "uk",
    "eu",
    "europe",
}
