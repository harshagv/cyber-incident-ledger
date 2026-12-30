"""Incident wording and headline shapes in languages other than English.

Used the same way as collectors/signals.py: headlines and feed descriptions are read in memory
and only derived facts (is it an incident, which organisation) are passed on. Each language
gives the words for an incident, and optionally the shapes that name the organisation:

* before: "<Organisation> <verb>", for example "Fnac España alerta de una brecha";
* after:  "<incident> <preposition> <Organisation>", for example "Cyberangriff auf Beispiel AG".

A name found here still has to pass the checks in signals.py. Reports in a language without
shapes are kept without a name, never dropped.
"""

from __future__ import annotations

import re

INCIDENT_WORDS = {
    "es": r"ciber-?(?:ataques?|incidentes?)|ataques? (?:inform[aá]ticos?|cibern[eé]ticos?|de ransomware)|"
    r"incidentes? de (?:ciber)?seguridad|brechas? de (?:seguridad|datos)|"
    r"(?:fugas?|filtraci[oó]n|filtraciones|robos?|exfiltraci[oó]n) de (?:datos|informaci[oó]n)|"
    r"datos (?:\w+ )?(?:robados|filtrados|expuestos)|hacke(?:o|os|ad[oa]s?|an|aron)|"
    r"accesos? no autorizados?",
    "pt": r"ataques? (?:hackers?|cibern[eé]ticos?)|vazamentos? de (?:dados|informa[cç][oõ]es)|"
    r"viola[cç][aã]o de dados|incidentes? de (?:ciber)?seguran[cç]a|acessos? n[aã]o autorizados?|"
    r"invas[aã]o hacker|dados (?:vazados|roubados|expostos)|roubo de dados",
    "fr": r"cyber-?(?:attaques?|incidents?)|(?:fuites?|vols?|violations?|exfiltration) de donn[eé]es|"
    r"piratages?|pirat[eé]e?s?|acc[eè]s (?:non autoris[eé]s?|frauduleux|ill[eé]gitimes?)|"
    r"donn[eé]es (?:\w+ )?(?:vol[eé]es|d[eé]rob[eé]es|expos[eé]es)|ran[cç]ongiciels?|"
    r"incidents? de (?:cyber)?s[eé]curit[eé]",
    "de": r"cyber-?(?:angriffe?n?|attacken?|vorf[aä]lle?|kriminelle)|hacker-?(?:angriffe?|attacken?)|"
    r"daten-?(?:lecks?|pannen?|diebstahl|abfluss|klau)|(?:it-?)?sicherheitsvorf[aä]lle?|"
    r"unbefugte[rn]? zugriffe?|gehackt|ransomware-?(?:angriffe?|attacken?)|"
    r"daten (?:\w+ )?(?:gestohlen|entwendet|abgeflossen|erbeutet)",
    "it": r"attacc(?:o|hi) (?:informatic[oi]|hacker|cyber|ransomware)|cyber-?attacc(?:o|hi)|"
    r"violazion[ei] (?:dei|di) dati|furt[oi] di dati|accessi? (?:non autorizzat[oi]|abusiv[oi])|"
    r"dati (?:\w+ )?(?:rubati|esfiltrati|sottratti)|incident[ei] informatic[oi]",
    "nl": r"cyber-?aanval(?:len)?|datalek(?:ken)?|gehackte?|datadiefstal|ransomware-?aanval(?:len)?|"
    r"getroffen door (?:een )?hack|(?:klant|persoons)?gegevens (?:\w+ )?(?:gestolen|gelekt)|"
    r"beveiligingsincident(?:en)?|gestolen data",
    "nordic": r"cyberangrepp\w*|cyberangreb\w*|dataangrep\w*|dataintr[aå]ng\w*|datal[aä]ck(?:a|age|or)\w*",
    "pl": r"cyberatak\w*|wyciek\w* danych|atak\w* hakersk\w*",
    "tr": r"siber sald[ıi]r[ıi]\w*|veri (?:ihlali|s[ıi]z[ıi]nt[ıi]s[ıi])\w*",
    "id": r"serangan siber|kebocoran data|peretasan|diretas",
    "vi": r"tấn công mạng|lộ dữ liệu|rò rỉ dữ liệu",
}
# scripts where \b does not separate words
INCIDENT_WORDS_NO_SPACES = {
    "ja": r"不正アクセス|サイバー攻撃|サイバー被害|ランサムウェア|情報漏(?:えい|洩|れ)|"
    r"(?:情報|データ|メール).{0,8}(?:流出|漏えい|漏洩|窃取)|(?:システム|サーバ|サイト).{0,6}侵害",
    "ko": r"해킹|랜섬웨어|사이버 ?(?:공격|침해)|침해 ?사고|(?:정보|데이터) ?유출",
    "zh": r"資安(?:事件|事故)|(?:網路|網絡|网络)(?:攻擊|攻击)|(?:駭客|黑客)(?:攻擊|攻击|入侵)|勒索(?:軟體|軟件|病毒|软件)|"
    r"(?:資料|個資|數據|数据|信息|資訊)(?:外洩|洩露|洩漏|泄露|泄漏|外流)",
    "ru": r"кибератак|кібератак|хакерск\w+ атак|утечк\w+ данных|витік даних",
    "ar": r"هجوم (?:سيبراني|إلكتروني)|هجمات (?:سيبرانية|إلكترونية)|تسريب (?:ال)?بيانات|اختراق",
    "hi": r"साइबर (?:अटैक|हमल)|डेटा (?:लीक|चोरी)",
    "th": r"โจมตีทางไซเบอร์|ข้อมูลรั่วไหล",
}
INCIDENT = re.compile(
    r"\b(?:" + "|".join(INCIDENT_WORDS.values()) + r")\b|" + "|".join(INCIDENT_WORDS_NO_SPACES.values()),
    re.I,
)

_WORD = r"[A-ZÀ-ÖØ-Þ][\w&.'’\-]*"
_NAME = rf"(?P<org>{_WORD}(?:\s+(?:{_WORD}|de|del|della|di|du|des|do|da|y|et|e|und|of|van|&)){{0,5}}?)"
_NAME_END = rf"(?P<org>{_WORD}(?:\s+(?:{_WORD}|de|del|della|di|du|des|do|da|van|&\s*{_WORD}))*)"

_BEFORE = {
    "es": r"(?:sufre|sufri[oó]|confirma|alerta|comunica|investiga|reconoce|admite|notifica|informa|avisa|"
    r"detecta|v[ií]ctima)",
    "pt": r"(?:sofre|sofreu|confirma|investiga|comunica|admite|detecta|[eé] (?:alvo|v[ií]tima)|foi alvo)",
    "fr": r"(?:victime|confirme|alerte|annonce|subit|reconna[iî]t|pirat[eé]e?s?|touch[eé]e?s?|vis[eé]e?s?|"
    r"frapp[eé]e?s?|cibl[eé]e?s?|informe|pr[eé]vient)",
    "de": r"(?:best[aä]tigt|meldet|informiert|opfer|gehackt|f[aä]hrt|schaltet|wurde|von|verliert|erleidet)",
    "it": r"(?:colpit[ao]|conferma|vittima|sotto attacco|comunica|subisce|ammette)",
    "nl": r"(?:getroffen|bevestigt|meldt|schikt|waarschuwt|slachtoffer|gehackt|lekt)",
}
_AFTER = {
    "es": r"(?:ciber-?ataque|ataque \w+|hackeo|(?:brecha|robo|fuga|filtraci[oó]n) de \w+)"
    r"(?: \w+)? (?:a|al|contra|en|de|del)(?: la| el| los| las)?",
    "pt": r"(?:ciber-?ataque|ataque \w+|vazamento de dados|invas[aã]o) (?:a|ao|[aà]|contra|n[oa]|d[oae])",
    "fr": r"(?:cyber-?attaque|piratage|intrusion|(?:fuite|vol|violation) de donn[eé]es)"
    r"(?: massive?)? (?:contre|chez|visant|de|du|au|[aà]|sur)(?: la| le| les)?(?: l['’])?",
    "de": r"(?:cyber-?angriff|cyber-?attacke|hacker-?angriff|daten-?(?:leck|panne|diebstahl|klau)|unbefugter zugriff|"
    r"ransomware-?angriff|sicherheitsvorfall|cyber-?vorfall|datenabfluss) (?:auf|bei|gegen|beim)(?: den|"
    r" die| das| der)?",
    "it": r"(?:attacco \w+|cyber-?attacco|data breach|(?:furto|violazione) (?:di|dei) dati)"
    r" (?:ai|alla|al|a|contro|di|della|del|in)(?: la| il)?",
    "nl": r"(?:hack|datalek|cyber-?aanval|ransomware-?aanval)(?: (?:bij|op|van))?(?: de| het)?",
}
# (?i:...) keeps the words case-insensitive while the name must still start with a capital
BEFORE = [re.compile(rf"^(?:\W*){_NAME}\s+(?:[a-zà-ÿ]\w*\s+)?(?i:{v})\b") for v in _BEFORE.values()]
AFTER = [re.compile(rf"\b(?i:{v})\s*{_NAME_END}") for v in _AFTER.values()]

# "不正アクセスで個人情報が流出 - <organisation>": Japanese security news puts the name last.
# A tail with hiragana is a phrase, not a name.
_JA_TAIL = re.compile(r"\s[-–—]\s(?P<org>[^\u3040-\u309f、。「」?？]{2,25})$")
_JA = re.compile(r"[\u3040-\u30ff]")
# "Hackerangriff: Coinbase verliert ...": German headlines often lead with a label
_DE_LABEL = re.compile(r"^[\w äöüÄÖÜß-]{3,40}:\s+")
# A word for the kind of business before its name: "US-Anbieter ZeroTier", "Kryptobörse Coinbase"
DESCRIPTOR = re.compile(
    r"^(?:(?:US-)?(?:[A-Z][\w-]*-)?(?:Anbieter|Bewertungsdienst|Krypto-?b[oö]rse|Versender|Dienstleister|"
    r"Hersteller|"
    r"Konzern|H[aä]ndler|Versicherer)|\w+bedrijf|(?:Banco )(?=Banco )|Grupo(?= [A-Z]\w+ [A-Z]))\s+(?=[A-Z])"
)


def is_incident(text: str) -> bool:
    return bool(INCIDENT.search(text))


def names(headline: str) -> list[str]:
    """Possible organisation names in a non-English incident headline, best first."""
    if not is_incident(headline):
        return []
    if _JA.search(headline):
        m = _JA_TAIL.search(headline)
        return [m["org"].strip()] if m else []
    out = []
    for text in dict.fromkeys((headline, _DE_LABEL.sub("", headline))):
        for rx in (*BEFORE, *AFTER):
            m = rx.search(text)
            if m and m["org"] not in out:
                out.append(m["org"].strip())
    return out
