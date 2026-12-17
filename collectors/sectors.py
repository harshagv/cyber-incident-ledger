"""Map standard industry codes to the ledger's sector list."""

from __future__ import annotations

US_STATES = set(
    [
        "AL",
        "AK",
        "AZ",
        "AR",
        "CA",
        "CO",
        "CT",
        "DE",
        "FL",
        "GA",
        "HI",
        "ID",
        "IL",
        "IN",
        "IA",
        "KS",
        "KY",
        "LA",
        "ME",
        "MD",
        "MA",
        "MI",
        "MN",
        "MS",
        "MO",
        "MT",
        "NE",
        "NV",
        "NH",
        "NJ",
        "NM",
        "NY",
        "NC",
        "ND",
        "OH",
        "OK",
        "OR",
        "PA",
        "RI",
        "SC",
        "SD",
        "TN",
        "TX",
        "UT",
        "VT",
        "VA",
        "WA",
        "WV",
        "WI",
        "WY",
        "DC",
        "PR",
    ]
)


def sector_from_sic(sic: str | int | None) -> str:
    try:
        s = int(sic)
    except (TypeError, ValueError):
        return "other"
    ranges = [
        ((2830, 2836), "healthcare"),
        ((2911, 2911), "energy"),
        ((3570, 3579), "technology"),
        ((3600, 3699), "technology"),
        ((3760, 3769), "defense"),
        ((3812, 3812), "defense"),
        ((3840, 3851), "healthcare"),
        ((1300, 1399), "energy"),
        ((2000, 3999), "manufacturing"),
        ((4830, 4841), "media"),
        ((4800, 4899), "telecommunications"),
        ((4941, 4941), "water"),
        ((4900, 4999), "energy"),
        ((4000, 4799), "transportation"),
        ((5812, 5813), "hospitality"),
        ((5200, 5999), "retail"),
        ((5000, 5199), "retail"),
        ((6000, 6799), "finance"),
        ((7000, 7099), "hospitality"),
        ((7370, 7379), "technology"),
        ((7800, 7999), "media"),
        ((8000, 8099), "healthcare"),
        ((8111, 8111), "legal"),
        ((8200, 8299), "education"),
        ((9100, 9999), "government"),
    ]
    for (lo, hi), sector in ranges:
        if lo <= s <= hi:
            return sector
    return "other"


def sector_from_naics(naics: str | None) -> str:
    code = str(naics or "")
    prefixes = [
        ("5112", "technology"),
        ("518", "technology"),
        ("5415", "technology"),
        ("517", "telecommunications"),
        ("51", "media"),
        ("52", "finance"),
        ("62", "healthcare"),
        ("61", "education"),
        ("92", "government"),
        ("22", "energy"),
        ("211", "energy"),
        ("48", "transportation"),
        ("49", "transportation"),
        ("44", "retail"),
        ("45", "retail"),
        ("42", "retail"),
        ("72", "hospitality"),
        ("5411", "legal"),
        ("31", "manufacturing"),
        ("32", "manufacturing"),
        ("33", "manufacturing"),
        ("813", "non-profit"),
    ]
    for prefix, sector in prefixes:
        if code.startswith(prefix):
            return sector
    return "other"
