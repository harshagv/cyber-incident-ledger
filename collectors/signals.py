"""Keyword signals shared by the government-feed and news collectors.

These read headlines and feed descriptions *in memory only*. Nothing here is
stored; only the derived facts (types, a record count, a victim organisation
name) are passed on, and every summary is written from a template.
"""

from __future__ import annotations

import re

from . import languages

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

_BREACH_OTHER = re.compile(
    r"\b(brechas? de|filtraci[oó]n de|fuga de|robo de|vazamento de|fuites? de|vols? de|violation de|"
    r"violazione de|furto di) (seguridad|datos|dados|donn[eé]es|dati)|\bdaten(leck|panne|diebstahl)|"
    r"\bdatalek|情報.{0,8}(流出|漏)|유출|(資料|個資|数据|信息)(外洩|泄露|泄漏)",
    re.I,
)
_RANSOM_OTHER = re.compile(r"ran[cç]ongiciel|ランサムウェア|랜섬웨어|勒索(軟體|軟件|病毒|软件)", re.I)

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
    if RANSOMWARE.search(text) or _RANSOM_OTHER.search(text):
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
    if (BREACH.search(text) or _BREACH_OTHER.search(text)) and "ransomware" not in types:
        types.append("data-breach")
    if not types and re.search(r"\bmalware|backdoor|botnet|trojan\b", text, re.I):
        types.append("malware")
    return types or ["other"]


# A report about an incident at an organisation, as opposed to other technology news.
_INCIDENT_EN = re.compile(
    r"\b(cyber[- ]?(security[- ])?(attack|incident|breach|intrusion|event|raid)(s|ed)?|"
    r"(data|security|privacy|network|systems?|IT) (breach|incident|leak|intrusion|compromise)(es|s)?|"
    r"breach(ed|es|ing)?|hack(ed|s|ers?|ing)?|ransomware|"
    r"(data|records?|information|code) (theft|stolen|exfiltrat\w+|exposed)|exfiltrat(ed|ion)|"
    r"(stolen|stole|steals?|leaked) (\w+ ){0,3}(data|records?|details|credentials|files|documents|code)|"
    r"unauthori[sz]ed (\w+ )?(access|activity|transactions?|party|third party)|"
    r"credentials? (stuffing|attack|theft|compromise)|(compromised|stolen|hijacked) (\w+ )?"
    r"(credentials?|accounts?|logins?|passwords?)|accounts? (takeover|compromised|hijack\w*)|"
    r"social[- ]engineering|(phishing|vishing|supply[- ]chain|DDoS|malware) (attack|incident|breach)s?|"
    r"(malicious|suspicious) (activity|traffic|access)|(under|by) attack|(crypto|cyber|bank) (theft|heist)|"
    r"exploit (after|drains?|that drained))\b",
    re.I,
)


class _Incident:
    """English wording, or the same in one of the languages in languages.py."""

    @staticmethod
    def search(text: str):
        return _INCIDENT_EN.search(text) or languages.INCIDENT.search(text)


INCIDENT = _Incident()

# How it happened, as far as the report says. These describe a lead for the editor; they are
# not incident types and never reach an entry.
HOW = {
    "credential attack": re.compile(
        r"\bcredentials?\b|\baccount takeover|\b(stolen|compromised) (\w+ )?(login|password|account|"
        r"session)s?|"
        r"\blogin was used\b",
        re.I,
    ),
    "social engineering": re.compile(
        r"\bsocial[- ]engineering|\b(phish|vish|smish)ing\b|\bimpersonat\w+|\bfake (IT|help ?desk|support)\b|"
        r"\bingenier[ií]a social\b",
        re.I,
    ),
    "third party": re.compile(
        r"\bthird[- ]party\b|\b(supplier|vendor|contractor|distributor|subcontractor|MSP)s?\b|"
        r"\b(service|software|website|cloud|technology|IT|hosting) (provider|partner|company)s?\b|"
        r"\bsupply[- ]chain\b|\b(proveedor|prestataire|sous-traitant|fornitore|Dienstleister|"
        r"leverancier)\b|委託先",
        re.I,
    ),
    "precautionary shutdown": re.compile(
        r"\bprecaution\w*|\b(shut(s|ting)?|shutdown|took|take[sn]?|taking|pull(s|ed)?|paus(es|ed|ing)|"
        r"suspend(s|ed)?|"
        r"disconnect(s|ed)?)\b.{0,60}\b(systems?|networks?|services?|portals?|platforms?|offline|banking)\b|"
        r"\bvorsorglich\b|\bpreventiv\w+|\bpar pr[eé]caution\b|停止",
        re.I,
    ),
    "unauthorised access": re.compile(
        r"\bunauthori[sz]ed\b|\bintru(sion|der)s?\b|\bgain(s|ed|ing)? access\b|\bbroke into\b|"
        r"\bno autorizado|\bnon autoris|\bunbefugt|不正アクセス",
        re.I,
    ),
    "data theft": re.compile(
        r"\b(stole|steals?|stolen|theft|exfiltrat\w+|copied|extracted|siphon\w+)\b|"
        r"\b(robo|vol|furto|diebstahl|entwendet|gestohlen|roubo)\b|流出|窃取",
        re.I,
    ),
}


def how_it_happened(text: str) -> list[str]:
    return [k for k, rx in HOW.items() if rx.search(text)]


# Wording that suggests an official disclosure exists for an editor to find.
DISCLOSED = re.compile(
    r"\b(ASX|(stock|securities) exchanges?|SEBI|SEC (filing|disclosure)|(filing|filed) (with|to) the SEC|"
    r"(told|informed) (investors|shareholders|the market)|"
    r"(market|regulatory|exchange) (announcement|filing|disclosure)|8-K|"
    r"OAIC|(information|privacy) commissioner|data protection (authority|commission)|"
    r"(notified|informed|reported (it |the \w+ )?to) (the )?(\w+ )?(regulators?|authorities))\b",
    re.I,
)


# ---------------------------------------------------------------------------- origin

# Where a report got its information. Ten outlets repeating one company statement or one
# attacker's boast are one origin, not ten.
STATEMENT, ATTACKER, NOT_STATED = "the organisation's own statement", "an attacker's claim", "not stated"
_STATEMENT = re.compile(
    r"\b(in an? (\w+ )?(statement|filing|notice|announcement|blog post|disclosure|notification|letter)|"
    r"(told|tells|informed|informs|notified|notifying|notifies|warned|warns|emailed|emails) (the )?(\w+ )?"
    r"(ASX|market|investors|shareholders|regulators?|customers|clients|members|partners|patients|users|"
    r"staff|employees)|"
    r"(filing|filed|disclosed|reported) (with|to) (the )?\w+|"
    r"confirm(s|ed)?|disclose[sd]?|acknowledge[sd]?|admit(s|ted)?|detect(s|ed)|"
    r"confirma|reconoce|alerta de|comunica|admite|confirme|reconna[iî]t|annonce|best[aä]tigt|meldet|"
    r"conferma|ammette|bevestigt|meldt)\b",
    re.I,
)
_ATTACKER = re.compile(
    r"\b(hackers?|threat actors?|attackers?|cybercriminals?|extortion \w+|ransomware (gang|group|crew)|"
    r"ShinyHunters|Scattered \w+|LockBit|Akira|Qilin|Cl0p|Clop)\b.{0,60}?"
    r"\b(claim(s|ed|ing)?|boast\w*|advertis\w+|post(s|ed)|list(s|ed)|offer(s|ed|ing)?)\b|"
    r"\b(allegedly|dark web (post|listing))\b",
    re.I,
)
_OUTLETS = {
    "bleepingcomputer": "BleepingComputer",
    "the record": "The Record (Recorded Future News)",
    "krebsonsecurity": "KrebsOnSecurity",
    "krebs on security": "KrebsOnSecurity",
    "the hacker news": "The Hacker News",
    "dark reading": "Dark Reading",
    "databreaches.net": "DataBreaches.net",
    "securityweek": "SecurityWeek",
    "itnews": "iTnews",
    "techcrunch": "TechCrunch",
    "reuters": "Reuters",
    "bloomberg": "Bloomberg",
    "404 media": "404 Media",
    "wired": "WIRED",
    "the guardian": "The Guardian",
    "abc news": "ABC News",
    "the australian financial review": "The Australian Financial Review",
    "the sydney morning herald": "The Sydney Morning Herald",
}
_CREDIT = re.compile(
    r"\b(?:(?:first |originally )?reported by|according to|told|as reported by|spotted by)\s+("
    + "|".join(re.escape(o) for o in sorted(_OUTLETS, key=len, reverse=True))
    + r")(?!\w)",
    re.I,
)


def origin_of(text: str, outlet: str) -> str:
    """Who the report relies on, as far as its headline and summary say.

    The strongest basis wins: a company's statement, then an attacker's claim, then another
    outlet's reporting. Feeds carry only a short summary, so this is often "not stated".
    """
    if _STATEMENT.search(text):
        return STATEMENT
    if _ATTACKER.search(text):
        return ATTACKER
    m = _CREDIT.search(text)
    if m and _OUTLETS[m[1].lower()] != outlet:
        return _OUTLETS[m[1].lower()]
    return NOT_STATED


# --------------------------------------------------------------------------- victims

# "HK: Matilda hospital hit by ..." and "ciberseguridad | Un ciberataque ..." start with a label
_LABEL = re.compile(
    r"^(?:[A-Z]{2,3}: |[\w ]{3,20} \| |(?:Exclusive|EXCLUSIVE|Update|UPDATE|Breaking|BREAKING): )"
)

# "German manufacturer Example Contact shuts down ...": what it is, then its name
_WHAT_IT_IS = re.compile(
    r"^(?:[A-Z][\w\-]*\s+)?(?:[a-z\-]+\s+){0,3}(?:manufacturer|maker|\w+maker|retailer|supplier|"
    r"distributor|insurer|"
    r"lender|bank|airline|giant|firm|company|group|operator|provider|chain|developer|brand|startup|platform|"
    r"vendor|utility|telco)\s+(?=[A-Z])"
)

# Headline shapes such as "Acme Corp confirms data breach" or
# "Ransomware attack disrupts Example Health". Only organisation-looking names are
# accepted: we require an organisation word or a multi-word capitalised name, and
# reject anything that looks like a person's honorific or a generic subject.
_LEAD = re.compile(
    r"(?:^|(?<=\s))(?P<org>(?:[A-Z]|\d[A-Z])[\w&.'\-]*(?:\s+(?:[A-Z][\w&.'\-]*|of|for|and|&|de|du|the|"
    r"hospital|university|clinic|bank|schools?|college|airport|hotels?)){0,6}?)"
    r"(?:'s)?(?:\s+(?:department|ministry|agency|council|group))?(?:\s+\"[^\"]{1,60}\")?"
    r"\s+(?:says|said|confirms?|discloses?|reveals?|notifies|notifying|warns|detects?|detected|"
    r"breached|hacked|compromised|(?:was |is )?targeted (?:by|in)|pauses|suspends|faces|"
    r"hit by|hit with|suffers|struck by|investigating|investigates|reports?|reported|admits|security breach|"
    r"probes|acknowledges|launches (?:an )?investigation|takes? (?=.{0,60}\boffline\b)|"
    r"data breach|breach|cyberattack|(?:credential|phishing|supply[- ]chain) attack|cyber attack|"
    r"cyber breach|cyber incident|ransomware attack|"
    r"attack|hack|outage|"
    # headlines in title case; only phrases that are about an incident on their own
    r"Confirms|Discloses|Suffers|Notifies|Investigates|Investigating|Probes|Hit [Bb]y|Detects|"
    r"Reports|Says|Reveals|Breached|Hacked|Faces|(?:Breach|Hack)(?= (?:Expose|Leak|Affect|Impact|Hit|"
    r"Compromise|Illustrate))|"
    r"Data Breach|Cyber Breach|Cyber Incident|Cyber Attack|Cyberattack|Ransomware Attack)\b"
)
_AFTER = re.compile(
    r"\b(?i:(?:cyber-?)?attack on|breach at|breach of|attack at|hack of|hack at|incident at|hits|hit|"
    r"disrupts|"
    r"disrupts access to|cripples|targets|knocks|"
    r"shuts down)\s+(?P<org>[A-Z][\w&.'\-]*(?:\s+(?:[A-Z][\w&.'\-]*|of|and|&|the)){0,5})"
)
# "Hackers breach partner environments at Dicker Data", "golfers caught in Golf Australia data breach"
_HACKERS_HIT = re.compile(
    r"\b(?:[Hh]ackers?|[Aa]ttackers?|[Ii]ntruders?|[Cc]ybercriminals|[Tt]hieves|[Rr]ansomware (?:gang|"
    r"group))\b.{0,80}?"
    r"\b(?i:breach(?:ed)?|hack(?:ed)?|compromised?|targeted|attacked|at|from|into|"
    r"made off with)\s+(?P<org>[A-Z][\w&.'\-]*(?:\s+(?:[A-Z][\w&.'\-]*|of|&)){0,5})"
)
_IN_BREACH = re.compile(
    r"\bin\s+(?:the\s+)?(?P<org>[A-Z][\w&.'\-]*(?:\s+(?:[A-Z][\w&.'\-]*|of|&)){0,4})\s+"
    r"(?:data breach|breach|hack|cyber ?attack|cyber incident|ransomware attack)\b"
)
# "nib hit by cyber breach": a headline that starts in lower case starts with a brand name
_LOWER_BRAND = re.compile(
    r"^(?P<org>(?!(?:how|why|what|when|iphone|ipad|ios|macos)\b)[a-z][a-z0-9]{1,14})\s+"
    r"(?:hit by|breach|data breach|confirms|discloses|investigates|investigating|probes|suffers|says)\b"
)
# "AMP Bank home loan customers caught in data breach", "Stolen Woolworths data left on server"
_PEOPLE_OF = re.compile(
    r"^(?P<org>[A-Z][\w&.'\-]*(?:\s+(?:of\s+)?[A-Z][\w&.'\-]*){0,4})(?:\s+[a-z][\w\-]*){0,3}\s+"
    r"(?:customers|members|clients|patients|policyholders|staff|employees|passengers|students|technician)\s+"
    r"(?:caught(?: up)? in|exposed in|affected by|hit by|(?:account|login)s? (?:was |were )?(?:used to|"
    r"compromised|hijacked))\b"
)
# "Ivanti shuts down cloud services after cyberattack": the subject took its own systems down
_OWN_SHUTDOWN = re.compile(
    r"^(?P<org>[A-Z][\w&.'\-]*(?:\s+[A-Z][\w&.'\-]*){0,4})\s+"
    r"(?:shuts(?: down)?|shut down|suspends|pauses|takes|took|disconnects)\s.*"
    r"\b(?:after|following|over|amid)\b.*\b(?:attack|cyberattack|breach|hack|incident|theft|activity)\b"
)
_STOLEN = re.compile(
    r"\b[Ss]tolen\s+(?P<org>[A-Z][\w&.'\-]*(?:\s+[A-Z][\w&.'\-]*){0,3})\s+(?:data|records|customer|files)\b"
)
# "About 494,000 Singapore Pools users' data compromised in cybersecurity incident"
_THEIR_DATA = re.compile(
    r"(?:^|\s)(?P<org>[A-Z][\w&.'\-]*(?:\s+(?:[A-Z][\w&.'\-]*|of|&)){0,4})\s+"
    r"(?:users|customers|patients|members|clients|students|staff)'?\s+(?:\w+\s+)?(?:data|details|records|"
    r"information)\s+"
    r"(?:\w+\s+){0,2}(?:compromised|exposed|stolen|leaked|accessed)\b"
)
# A plural verb means the subject is a list: "Kmart and Aldi Australia disclose cyberattacks"
_PLURAL = re.compile(
    r"^(?P<orgs>[A-Z][\w&.'\-]*(?:(?:,|\s+and|\s+&)?\s+[A-Z][\w&.'\-]*){1,8})\s+"
    r"(?:confirm|disclose|reveal|investigate|suffer|say|face|report|detect|among|Face|Among|Confirm|"
    r"Disclose|Investigate)\s"
)
# Place words that mark a two-word name as an organisation's local arm ("Aldi Australia",
# "Australia Post"). Words that are also given names (Jordan, Georgia, India) are left out.
_PLACE_IN_NAME = re.compile(
    r"\b(Australia|Zealand|NZ|ANZ|UK|USA|Singapore|Canada|Malaysia|Japan|Europe|Espa[nñ]a|Italia|Deutschland|"
    r"M[eé]xico|Brasil|Nederland|Queensland|NSW)\b"
)
# Last words that are not surnames, so "Quest Diagnostics" is not taken for a person
_COMPANY_ENDING = re.compile(
    r"\s(Diagnostics|Laboratories|Labs|Foods|Stores|Retail|Entertainment|Airways|Logistics|"
    r"Industries|Solutions|Brands|Pharmacy|Clinic)$"
)
_REGIONS = re.compile(r"^(Western|South|Southern|Northern|Eastern|North|Central|New)\s+\w+$")
_ORG_WORDS = re.compile(
    r"\b(Inc|Corp|Corporation|Ltd|LLC|PLC|Group|Holdings|Bank|Health|Healthcare|Hospital|"
    r"University|College|Council|City|County|Airlines?|Airport|Insurance|Energy|Telecom|"
    r"Systems|Technologies|Software|Networks|Services|Financial|Motors|Pharma|Medical|"
    r"Police|Affairs|Treasury|Commission|Ministry|Department|Agency|Government|Authority|"
    r"Company|Co|AG|SE|SA|GmbH|NV|BV|Banco|Banque|Universidad|Universit[eéàä]t?|Universidade|H[oô]pital|"
    r"Bureau|Institute|Foundation|School|Schools|Clinic|Hotels?|LTD|Ayuntamiento|Mairie|Ministerio|"
    r"Minist[eè]re|Klinikum|Stadt|Gemeente|Comune|Regione)\b"
)
# Subjects that report on incidents elsewhere: "Huntress says ..." is not about Huntress.
_REPORTERS = re.compile(
    r"^(Huntress|Mandiant|Kaspersky|ESET|"
    r"Sophos|Proofpoint|Trend Micro|Palo Alto Networks|Unit 42|CrowdStrike|Cisco Talos|Check Point|Rapid7|"
    r"Arctic Wolf|Wiz|Cloudflare|Symantec|SentinelOne|Zscaler|Recorded Future|Group-IB|Malwarebytes|"
    r"Bitdefender|"
    r"Microsoft|Google|Fortinet|Reuters|Bloomberg)\b"
)
_SPEAKS = re.compile(r"^\s*(warns|reports|reveals|says|said|detects|detected)\b", re.I)
_OWN = re.compile(
    r"\b(its|own|customers?|breached)\b|"
    r"\b(hackers?|attackers?) (stole|copied|accessed) (the )?(code|source|data|customer)|"
    r"^\s*(reports|detects|detected|reveals|says) (an? )?(\w+ )?(cyber|security|data|breach|incident|"
    r"intrusion)",
    re.I,
)
# Bodies that look into attacks on others: "FBI investigates breach at Example Bank" is about the
# bank. The agencies also announce and confirm what happened elsewhere.
_AGENCIES = re.compile(
    r"^(?:US |UK )?(?:CISA|FBI|NCSC|ACSC|ASD|NSA|BSI|ANSSI|ENISA|Europol|Interpol|INCIBE|CERT-\w+|NCA|"
    r"National Crime Agency|Secret Service)$"
)
_INVESTIGATORS = re.compile(
    r"^(?:ICO|OAIC|CNIL|AFP|Guardia Civil|Polic[ií]a Nacional|"
    r"(?:[A-Z][\w.\-]*\s+){0,3}(?:Police|Prosecutors?|Attorneys? General|"
    r"(?:Privacy|Information) Commissioner)(?:'s Office)?)$"
)
_INVESTIGATES = re.compile(
    r"^\s*(?:investigat\w+|prob(?:e|es|ing)|(?:launch|open)\w* (?:an? )?(?:\w+ )?(?:investigation|probe|"
    r"inquiry))\b",
    re.I,
)
_ANNOUNCES = re.compile(r"^\s*(?:warns?|reports?|reveals?|says?|said|detects?|detected|confirms?)\b", re.I)
# ... unless the incident is their own: "FBI confirms cyberattack", "CISA says breach hit its tool"
_THEIR_OWN = re.compile(
    r"\b(?i:its|their) own\b|\b(?i:on|of|at|in|into|from|to|hit|hits|stole|exposed|accessed|breached|"
    r"affecting) (?i:its)\b|"
    r"^\s*(?i:confirms?|reports?|reveals?|says?|said|detects?|detected) (?i:an? )?"
    r"(?i:(?:major|recent|possible|potential|internal) )?"
    r"(?i:cyber[\w-]*|security|data|breach|incident|intrusion|hack)\b"
    r"(?!.*\b(?:at|of|on|against) [A-Z])"
)
_AND = re.compile(r",\s*(?:and\s+)?|\s+and\s+")
# Criminal groups lead headlines too: they are never the victim
_GANGS = re.compile(
    r"^(ShinyHunters|Scattered|LockBit|Akira|Qilin|Cl0p|Clop|Lazarus|RansomHub|Medusa|Play|BlackCat|ALPHV|"
    r"DragonForce|Everest|INC Ransom|Safepay|Interlock|Rhysida|Black Basta)\b"
)
_GENERIC = re.compile(
    r"^(The|A|An|New|Hackers?|Ransomware|Cyber|Data|Security|Researchers?|Experts?|Police|"
    r"Report|Feds?|Microsoft Patch|Google Chrome|US|UK|EU|Chinese|Russian|Iranian|North|"
    r"Why|How|What|Week|Weekly|Critical|Massive|Major|Over|More|Millions?|Exclusive|Update)\b"
)
# "AI-driven cyberattack", "US Government Agencies hit by ..."
_NOT_A_NAME = re.compile(
    r"(-(channel|driven|based|enabled|powered|linked|backed|fuel+ed|assisted|aided|related)|\b(Agencies|"
    r"Companies|Firms|Banks))$",
    re.I,
)
# "Example Data Breach Investigation: Smith Jones LLP Probes Class Action Claims" is an advert, and
# the law firm that placed it is not the victim. Law firms are breached too, so the verb decides.
_LAW_FIRM = re.compile(r"\b(LLP|Law (Firm|Offices?|Group)|Attorneys( at Law)?)$", re.I)
_SEEKS_CLIENTS = re.compile(r"^\W*(probes?|investigat\w+|announces|files|reminds|encourages|urges)\b", re.I)
# "Cyberattack targets Hamburg hacker conference": the name is where the event is held
_EVENT = re.compile(r"^\s+(?:[a-z][\w-]*\s+){0,2}(?:conference|congress|summit|festival)\b")
# Title-case headlines run the name into the sentence: "Example University Takes Systems Offline"
_NAME_ENDS_AT = re.compile(
    r"(?:^|\s+)(?:Takes?|Taken|Taking|Took|Hits?|Behind|Stolen|Stole|Exposed|Exposes?|Settles?|Settlement|"
    r"Records?|Following|After|Amid|Over|Fears|Website|Websites|Suspected|Alleged|Permit|Sector|Lawmaker|"
    r"Affects?|Might|Could|"
    r"Monthly|"
    r"Most|Offline|Data(?= Stolen)|Customers?|Users?|Shuts?|Suspends?|Pauses?|Investigation|From|In|"
    r"Through|Via|With|Reportedly)(?=\s|$).*$"
)
_NOT_ACRONYMS = {
    "US",
    "UK",
    "EU",
    "UN",
    "AI",
    "IT",
    "PC",
    "TV",
    "ID",
    "NY",
    "LA",
    "DC",
    "HK",
    "SG",
    "NZ",
    "A",
    "I",
}
_INITIALS = re.compile(r"^(?:[A-Z]\.\s*)+$")
_HONORIFIC = re.compile(r"\b(Mr|Mrs|Ms|Dr|Sir|CEO|Founder|Senator|Rep)\b")


# "First Last" is how people's names look, so a two-word name needs more than capitals. It passes
# when it does not start with a given name and the headline describes something only an
# organisation does. Anything else is kept as a report without a name.
_GIVEN_NAMES = frozenset(
    """
    aaron abdul abdullah adam adrian ahmad ahmed aisha alan albert alejandro alex alexander alexandra
    ali alice amanda amy ana anders andre andrea andreas andrew andy angela ann anna anne anthony
    antonio arjun arthur ashley barbara ben benjamin bernard beth bill bob brad brandon brian bruce carl
    carla carlos carol caroline catherine charles charlie charlotte chen chloe chris christian christina
    christine christopher claire claudia craig daniel daniela david deborah dennis diana diego dmitry
    donald donna doug douglas dylan ed eduardo edward elena elizabeth ella emily emma eric erik ethan
    eva evan fatima felix fernando francesca francisco frank gabriel gary george giovanni grace graham
    grant greg gregory hannah hans harry hassan heather helen henry hiroshi hugo ian ibrahim igor
    isabella ivan jack jacob james jamie jan jane jason javier jay jean jeff jeffrey jennifer jeremy
    jessica jim joan joe joel john jon jonathan jordan jorge jose joseph joshua juan judith julia julian
    julie justin karen karl kate katherine kathleen keith kelly ken kenneth kevin kim kumar kyle larry
    laura lauren lee leon liam lily linda lisa liu lucas lucy luis luke maria marco marcus margaret
    mario mark martha martin mary matt matthew megan mehmet melissa michael michelle miguel mike mohamed
    mohammad mohammed muhammad nancy natalie nathan neil nicholas nick nicole nina noah oliver olivia
    omar oscar pablo pamela patricia patrick paul paula pedro peter phil philip pierre priya rachel
    rahul raj ralph ramesh raymond rebecca richard rick robert roberto robin roger ron rosa rose roy
    ruth ryan sam samantha samuel sandra sanjay sara sarah satoshi scott sean sergey shah sharon simon
    sofia sophie stefan stephanie stephen steve steven stuart sue suresh susan suzanne takashi tanya
    taylor ted teresa terry thomas tim timothy tina todd tom tony tracy tyler ursula vanessa victor
    victoria vikram vincent vladimir walter wang wayne wei wendy will william xi yan yuki yusuf zhang
    zoe
    """.split()  # noqa: SIM905 - a list of 200 strings is harder to read
)
_ORG_ONLY = re.compile(
    r"\b(shut(s|ting)?( down)?|takes|took|suspends|pauses|disconnects)\b.{0,40}\b(systems?|networks?|"
    r"services?|offline|"
    r"operations|production|banking)\b|\bdiscloses?\b|\bnotif(ies|ying)\b|"
    r"\b(company|manufacturer|maker|retailer|bank|lender|insurer|firm|provider|distributor|operator|vendor|"
    r"airline|hospital|university|agency|chain|brand|giant|supplier|customers)\b|"
    # the same in other languages, and data leaks, which people do not have
    r"\b(empresa|clientes|proveedor|entreprise|clients|Unternehmen|Kunden|Netzwerk|Konzern|azienda|clienti|"
    r"bedrijf|"
    r"klanten)\b|\b(cyber-?(attaque|angriff|attacke|aanval|attacco)|ciber-?ataque)|\b(filtraci[oó]n|brecha|"
    r"fuga|fuite|vols?|vazamento|violazione) de \w+|\bdaten(leck|panne)|"
    r"\bdatalek",
    re.I,
)
# "<name> data breach exposes ...", "<name> suffers cyberattack": said of organisations, not people
_HAPPENS_TO_ORG = re.compile(
    r"^\s*((suffers|hit by|hit with|struck by)\s+)?(an?\s+)?((data|cyber|security|credential|phishing|"
    r"supply[- ]chain)\s+(breach|"
    r"incident|attack)|cyber-?attack|ransomware)\b",
    re.I,
)


def _may_be_a_person(org: str, context: str, rest: str) -> bool:
    """`rest` is the headline after the name; `context` the whole headline and feed summary."""
    if org.split()[0].lower().strip(".'") in _GIVEN_NAMES:
        return True
    # accounts are hacked, networks are breached: "Hackers breach partner systems at Example Data"
    if re.search(rf"\b(?i:breach(?:ed)?)\s+(?:\w+\s+){{0,4}}{re.escape(org)}", context):
        return False
    return len(org.split()) == 2 and not (_HAPPENS_TO_ORG.match(rest) or _ORG_ONLY.search(context))


def _only_describes(org: str) -> bool:
    """True for a phrase that says what kind of thing was hit: "Finance Software", "Hospital"."""
    words = org.lower().removeprefix("the ").split()
    if not words:
        return False
    if len(words) == 1:
        return words[0] in _KINDS or words[0] in _TOPICS
    return words[-1] in _KINDS and all(w in _KINDS or w in _TOPICS or w in _COMMON_WORDS for w in words)


def names_nobody(org: str) -> bool:
    """True for words that are never an organisation: a country or a common noun, in any language.

    Also applied to leads already on the review list, so that a rule added here clears old mistakes.
    """
    word = org.strip().lower()
    return bool(
        word in _COUNTRIES
        or word in _COMMON_WORDS
        or _only_describes(org)
        or _WHEN.match(org)
        or languages.NOT_A_NAME.match(word)
        or _NOT_A_NAME.search(org)
    )


def _acceptable(org: str, context: str = "", rest: str = "") -> str | None:
    """The organisation name, tidied, or None if it does not look like one."""
    org = org.strip(" -–—:,'")  # noqa: RUF001 - dashes are intended
    org = _NAME_ENDS_AT.sub("", org)
    org = re.sub(r"'s?(\s+(AI|Cloud|Vibe|Website|Systems))?$", "", org)
    org = re.sub(r"'s\s+\w+\s+(Sandboxes|Servers|Accounts|Systems)$", "", org)
    # "Example Testing Environment", "Example-Sandboxes": the organisation, not its system
    org = re.sub(
        r"(?:\s+(Testing|Test|Staging|Cloud|Development))?[\s-](Environments?|Sandbox(es)?)$", "", org
    )
    org = re.sub(r"^.*\bGiant\s+(?=[A-Z])", "", org)  # "Gaming Giant Example"
    org = re.sub(r"(\s+(of|for|and|the|de|du|&))+$", "", org)
    org = languages.DESCRIPTOR.sub("", org)
    if names_nobody(org) or _GANGS.match(org) or _INITIALS.match(org) or _EVENT.match(rest):
        return None
    if _LAW_FIRM.search(org) and _SEEKS_CLIENTS.match(rest):
        return None
    # "Australia's Department of Home Affairs" names the department
    m = re.match(r"^(?P<place>[A-Z]\w+)'s\s+(?P<rest>.+)$", org)
    if m and m["place"].lower() in _COUNTRIES and _ORG_WORDS.search(m["rest"]):
        org = m["rest"]
    has_org_word = bool(_ORG_WORDS.search(org) or _ORG_WORDS.search(org.title()))
    if len(org) < 3 and (not (org.isupper() and org.isalpha()) or org in _NOT_ACRONYMS):
        return None
    if _HONORIFIC.search(org) or (_GENERIC.match(org) and not has_org_word):
        return None
    if names_nobody(org):  # again: the steps above may have shortened it
        return None
    # A single capitalised word is taken as a brand unless it is a common word. A longer name
    # needs an organisation word or a place ("Aldi Australia"), or wording that fits only an
    # organisation, because "First Last" is how people's names look. A compass point plus a
    # place is a region, not an organisation.
    if has_org_word or _COMPANY_ENDING.search(org):
        return org
    if _REGIONS.match(org):
        return None
    if _PLACE_IN_NAME.search(org) or len(org.split()) == 1:
        return org
    return None if _may_be_a_person(org, context, rest) else org


def _about_others(org: str, rest: str) -> bool:
    """True when the headline's subject only investigates or reports what happened elsewhere."""
    if _AGENCIES.match(org):
        speaks = _INVESTIGATES.match(rest) or _ANNOUNCES.match(rest)
        return bool(speaks and not _THEIR_OWN.search(rest))
    if _INVESTIGATORS.match(org):
        return bool(_INVESTIGATES.match(rest) and not _THEIR_OWN.search(rest))
    return bool(_REPORTERS.match(org) and _SPEAKS.match(rest) and not _OWN.search(rest))


def organisation_name(name: str, headline: str) -> str | None:
    """`name`, tidied, if it can be an organisation's. For names a model picked from a headline.

    The model has judged that it is an organisation, so capitals alone do not rule it out; a
    name that starts with a person's given name is still refused.
    """
    return _acceptable(name, f"{headline} (company)")


def victims_from_headline(headline: str, body: str = "") -> list[str]:
    """Organisations a headline names as victims, in order. Never a private individual.

    `body` (the feed's summary) only helps to tell an organisation from a person.
    """
    text = _LABEL.sub("", headline.strip().rstrip("."))
    text = text.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    m = _PLURAL.search(text)
    # "&" is left alone: it is usually part of one name ("Marks & Spencer")
    context = f"{text}. {body[:600]}"
    if m:
        names, rest = _AND.split(m["orgs"]), text[m.end("orgs") :]
        known = [o for o in map(_acceptable, names) if o]
        involved = [o for o in known if not _about_others(o, rest)]
        # keep the names we recognise; never join them into one
        if involved or (len(names) > 1 and not known):
            return involved
        if known:  # "FBI and CISA investigate breach at Example Bank": look for the bank
            text = known[0] + rest
    text = _WHAT_IT_IS.sub("", text)
    if languages.is_incident(text):
        found = (_acceptable(n, context) for n in languages.names(text))
        known = [n for n in found if n][:1]
        if known or not _INCIDENT_EN.search(text):
            return known
    m = _LOWER_BRAND.search(text)
    if m:
        return [m["org"]]
    shapes = [_THEIR_DATA, _PEOPLE_OF, _STOLEN, _OWN_SHUTDOWN, _LEAD, _IN_BREACH, _HACKERS_HIT, _AFTER]
    if re.match(r"(Hackers?|Attackers?|Intruders?|Cybercriminals|Thieves)\b", text):
        shapes.insert(0, _HACKERS_HIT)
    for rx in shapes:
        for m in rx.finditer(text):
            rest = text[m.end("org") :]
            org = _acceptable(m["org"], context, rest)
            if not org:
                continue
            subjects = _AND.split(org)  # "Google and FBI investigating cyberattack"
            others = [s for s in subjects if _about_others(s, rest)]
            if others:
                org = next((s for s in subjects if s not in others and _acceptable(s, context, rest)), None)
            if org:
                return [org]
    return []


NO_NAME = "no organisation recognised in the headline"


def victim_from_headline(headline: str) -> str | None:
    return next(iter(victims_from_headline(headline)), None)


# Country words found in organisation names and headlines. Only a hint for the editor: a lead's
# country never reaches an entry.
_COUNTRY_WORDS = {
    "AU": r"Australian?|NSW|Queensland|Victorian|Tasmania\w*|Sydney|Melbourne|Brisbane|Perth|Adelaide",
    "NZ": r"New Zealand|NZ|Auckland",
    "GB": r"UK|British|Britain|England|Scottish|Scotland|Wales|Welsh|London",
    "US": r"US|U\.S\.|American|United States|Texas|Florida|California|Wyoming|Maryland|Rhode Island",
    "CA": r"Canad(?:a|ian)|Ontario|Quebec|Toronto|B\. ?C\.",
    "IE": r"Ireland|Irish|Dublin",
    "IN": r"Indian?|Maharashtra|Punjab|Mumbai|Delhi|Kotak|Bandhan|RBI|SEBI|NSE|BSE|₹",
    "PK": r"Pakistani?",
    "SG": r"Singapore\w*",
    "MY": r"Malaysian?|Penang",
    "ID": r"Indonesian?",
    "TH": r"Thai(?:land)?",
    "VN": r"Vietnam\w*|Việt Nam",
    "PH": r"Philippines?|Filipino",
    "HK": r"Hong Kong|HK",
    "TW": r"Taiwan\w*|台灣",
    "CN": r"Chin(?:a|ese)",
    "JP": r"Japan(?:ese)?|JPN|Tokyo|日本",
    "KR": r"(?:South )?Korean?|Seoul|국내",
    "DE": r"German(?:y)?|Deutsch\w*|Berlin",
    "AT": r"Austrian?|Österreich\w*|Wien\w*",
    "CH": r"Swiss|Switzerland|Schweiz\w*",
    "FR": r"French|France|Français\w*|Bercy",
    "ES": r"Spanish|Spain|España|Española?s?|Madrid|Barcelona",
    "PT": r"Portug\w+",
    "IT": r"Ital(?:y|ian|ia|iana)",
    "NL": r"Dutch|Netherlands|Nederland\w*",
    "BE": r"Belgi(?:um|an|ë|que)",
    "PL": r"Pol(?:ish|and|ska)",
    "SE": r"Swed(?:en|ish)",
    "NO": r"Norw(?:ay|egian)",
    "DK": r"Danish|Denmark|Copenhagen",
    "FI": r"Fin(?:land|nish)",
    "UA": r"Ukrain\w+",
    "RU": r"Russian?",
    "IL": r"Israeli?",
    "AE": r"UAE|Dubai|Abu Dhabi",
    "SA": r"Saudi",
    "TR": r"Turk(?:ey|ish)|Türkiye",
    "ZA": r"South African?",
    "NG": r"Nigerian?",
    "KE": r"Kenyan?",
    "BR": r"Bra[sz]il\w*",
    "MX": r"Mexic\w+|México",
    "AR": r"Argentin\w+",
    "CL": r"Chilean?",
    "CO": r"Colombian?",
}
_COUNTRY_RX = {k: re.compile(rf"(?<!\w)(?:{v})(?!\w)") for k, v in _COUNTRY_WORDS.items()}


def country_of(name: str, headline: str = "") -> str | None:
    """The country the organisation's name points to, else the headline.

    None when neither says, or one points to several. The outlet's own country is no guide: an
    Australian outlet reports on Google too.
    """
    for text in (name, headline):
        found = [k for k, rx in _COUNTRY_RX.items() if rx.search(text)]
        if found:
            return found[0] if len(found) == 1 else None
    return None


def may_name_a_person(headline: str) -> bool:
    """True when a headline seems to name someone, so that it is not written to a public file."""
    return any(m[1].lower() in _GIVEN_NAMES for m in re.finditer(r"\b([A-Z][a-z]+)\s+[A-Z][a-z]+", headline))


# "Cyberattack on Monday", "attack on Christmas Day": when, not who. "Monday.com" is a company.
_WHEN = re.compile(
    r"^(?:(?:Mon|Tues|Wednes|Thurs|Fri|Satur|Sun)day|January|February|March|April|May|June|July|August|"
    r"September|October|November|December|Christmas (?:Day|Eve)|Boxing Day|New Year(?:'s)?(?: (?:Day|Eve))?)"
    r"(?:\s+(?:Morning|Afternoon|Evening|Night|\d+))?$",
    re.I,
)
# What was hit, when a headline does not say whose it is: a phrase made only of these words, ending
# in one of _KINDS. Words that end real names (Group, Bank, Ministry, "Indian Health Service") are
# left out.
_KINDS = frozenset(
    """
    account accounts app apps application applications chain company companies data database databases
    device devices ecosystem firm firms industry infrastructure institution institutions maker
    network networks operator operators organisation organisations organization organizations platform
    platforms portal portals product products provider providers records sector server servers
    services site sites software supplier suppliers systems tool tools vendor vendors
    """.split()  # noqa: SIM905
)
_TOPICS = frozenset(
    """
    accounting airline airport automotive banking billing business car city cloud computer corporate
    council county credit crypto customer defence defense digital education electricity email employee
    energy enterprise finance financial fintech food gas government grocery health healthcare hospital
    hotel hr industrial insurance internet it law legal local logistics management manufacturing
    medical military mobile oil online patient payment payments payroll pharmacy phone police power
    private public rail retail school security shipping student supply tax telecom telecommunications
    third-party train transport transportation travel university water web
    """.split()  # noqa: SIM905
)
_COMMON_WORDS = {
    "israeli",
    "israelis",
    "ukrainian",
    "ukrainians",
    "taiwanese",
    "americans",
    "australians",
    "canadians",
    "germans",
    "iranians",
    "italians",
    "russians",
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
    "organizations",
    "organisations",
    "bewertungsdienst",
    "healthcare",
    "energy",
    "export",
    "children",
    "bank",
    "dienstleister",
    "kryptobörse",
    "south korean",
    "north korean",
    "intruder",
    "intruders",
    "attackers",
    "customers",
    "users",
    "website",
    "websites",
    "banks",
    "sandboxes",
    "christmas",
    "australian",
    "american",
    "british",
    "canadian",
    "chinese",
    "french",
    "german",
    "indian",
    "iranian",
    "italian",
    "japanese",
    "korean",
    "russian",
    "spanish",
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
