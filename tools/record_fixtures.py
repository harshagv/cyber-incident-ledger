"""Record trimmed, real responses from each live source into tests/fixtures/sources/.

Run by hand when a source changes format:

    python -m tools.record_fixtures [source ...]

Fixtures are cut down to a few items. Anything that is someone else's prose
(news descriptions, breach descriptions, analyst notes) is replaced by a
placeholder, so the repository never carries copied article text. Sources we
cannot or may not fetch (disabled ones, and cyber.gov.au, which times out from
some networks) use hand-written fixtures marked SYNTHETIC.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import zipfile
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from defusedxml import ElementTree as SafeET

from collectors.base import Fetcher
from collectors.runner import load_registry

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "tests" / "fixtures" / "sources"
PLACEHOLDER = "[text removed from fixture]"


def write(name: str, filename: str, data: bytes | str) -> None:
    d = OUT / name
    d.mkdir(parents=True, exist_ok=True)
    (d / filename).write_bytes(data.encode() if isinstance(data, str) else data)
    print(f"  wrote {name}/{filename} ({len(data):,} bytes)")


def cap_descriptions(text: str, limit: int) -> str:
    """Shorten escaped-HTML descriptions without cutting an entity in half."""

    def cut(m):
        inner = m.group(2)
        if len(inner) <= limit:
            return m.group(0)
        inner = re.sub(r"&[^;]{0,10}$", "", inner[:limit])
        return m.group(1) + inner + m.group(3)

    return re.sub(r"(<description>)(.*?)(</description>)", cut, text, flags=re.S)


def trim_rss(body: bytes, keep: int, strip_text: bool, desc_limit: int = 4000) -> bytes:
    """Keep the first `keep` items; optionally blank descriptions/content."""
    text = body.decode("utf-8", "replace")
    items = re.findall(r"<item\b.*?</item>", text, re.S)
    for extra in items[keep:]:
        text = text.replace(extra, "")
    if strip_text:
        text = re.sub(r"(<description>).*?(</description>)", rf"\g<1>{PLACEHOLDER}\g<2>", text, flags=re.S)
        text = re.sub(r"<content:encoded>.*?</content:encoded>", "", text, flags=re.S)
    else:
        text = cap_descriptions(text, desc_limit)
    return text.encode()


def rec_kev(f, cfg):
    data = json.loads(f.get(cfg.url).content)
    vulns = sorted(data["vulnerabilities"], key=lambda v: v["dateAdded"], reverse=True)
    # a same-day same-product pair, a ransomware-known entry, a few recent, one very old
    pick, seen = [], set()
    by_key = {}
    for v in vulns:
        by_key.setdefault((v["dateAdded"], v["vendorProject"], v["product"]), []).append(v)
    pair = next(g for g in by_key.values() if len(g) >= 2)
    pick += pair[:2]
    pick += [v for v in vulns if v["knownRansomwareCampaignUse"] == "Known"][:2]
    pick += vulns[:5]
    pick.append(vulns[-1])
    out = []
    for v in pick:
        if v["cveID"] not in seen:
            seen.add(v["cveID"])
            out.append(v)
    data["vulnerabilities"] = out
    data["count"] = len(out)
    write(cfg.name, "kev.json", json.dumps(data, indent=1))
    return [v["cveID"] for v in out]


def rec_nvd(f, cfg, cves):
    page = None
    for cve in cves[:4]:
        body = json.loads(f.get(cfg.url, params={"cveId": cve}).content)
        if page is None:
            page = body
        else:
            page["vulnerabilities"] += body["vulnerabilities"]
    for v in page["vulnerabilities"]:  # drop long description text and references
        v["cve"]["descriptions"] = [{"lang": "en", "value": PLACEHOLDER}]
        v["cve"]["references"] = []
        v["cve"].pop("configurations", None)
    page["totalResults"] = page["resultsPerPage"] = len(page["vulnerabilities"])
    write(cfg.name, "page.json", json.dumps(page, indent=1))


def rec_epss(f, cfg, cves):
    write(cfg.name, "epss.json", f.get(cfg.url, params={"cve": ",".join(cves[:5])}).content)


def rec_ghsa(f, cfg):
    since = (date.today() - timedelta(days=730)).isoformat()
    items = json.loads(
        f.get(
            cfg.url, params={"type": "reviewed", "cwes": "506", "per_page": 100, "published": f">={since}"}
        ).content
    )
    with_cve = [a for a in items if a.get("cve_id")][:3]
    without = [a for a in items if not a.get("cve_id")][:2]
    keep = with_cve + without
    for a in keep:
        a["description"] = PLACEHOLDER
    write(cfg.name, "advisories.json", json.dumps(keep, indent=1))
    return [a["ghsa_id"] for a in with_cve]


def rec_osv(f, cfg, ghsa_ids):
    for gid in ghsa_ids[:2]:
        rec = json.loads(f.get(f"{cfg.url}/vulns/{gid}").content)
        rec["details"] = PLACEHOLDER
        write(cfg.name, f"{gid}.json", json.dumps(rec, indent=1))


def rec_feed(f, cfg, keep=12, strip=False):
    for i, url in enumerate((cfg.url, *cfg.extra_urls)):
        body = f.get(url).content
        write(cfg.name, f"feed{i}.xml", trim_rss(body, keep, strip))


def rec_enisa(f, cfg):
    body = f.get(cfg.url).content
    root = SafeET.fromstring(body)
    ns = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
    urls = []
    for u in root.iter(f"{ns}url"):
        loc = u.findtext(f"{ns}loc") or ""
        if "/news/" in loc or "/publications/" in loc:
            urls.append((loc, u.findtext(f"{ns}lastmod") or ""))
    urls = sorted(urls, key=lambda x: x[1], reverse=True)[:15]
    xml = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    xml += [f"<url><loc>{loc}</loc><lastmod>{lm}</lastmod></url>" for loc, lm in urls]
    xml.append("</urlset>")
    write(cfg.name, "sitemap.xml", "\n".join(xml))


def rec_mitre(f, cfg):
    bundle = json.loads(f.get(cfg.url, max_bytes=cfg.max_response_bytes).content)
    objs = bundle["objects"]
    want = {"APT28", "APT29", "Sandworm Team", "Lazarus Group", "Volt Typhoon", "Scattered Spider"}
    keep = [o for o in objs if o.get("type") == "intrusion-set" and o.get("name") in want]
    keep += [o for o in objs if o.get("type") == "intrusion-set" and o.get("revoked")][:1]
    keep += [o for o in objs if o.get("type") == "campaign"][:2]
    for o in keep:
        o["description"] = PLACEHOLDER
        o["external_references"] = [
            r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"
        ]
    bundle["objects"] = keep
    write(cfg.name, "bundle.json", json.dumps(bundle, indent=1))


def rec_hibp(f, cfg):
    data = json.loads(f.get(cfg.url).content)
    recent = sorted(data, key=lambda b: b["AddedDate"], reverse=True)
    keep = [
        b
        for b in recent
        if b["PwnCount"] >= 1_000_000
        and not any(b.get(k) for k in ("IsSensitive", "IsMalware", "IsStealerLog", "IsSpamList"))
    ][:3]
    keep += [b for b in recent if b["PwnCount"] < 1_000_000][:1]
    keep += [b for b in recent if b.get("IsStealerLog") or b.get("IsMalware")][:1]
    keep += [b for b in recent if not b.get("IsVerified") and b["PwnCount"] >= 1_000_000][:1]
    for b in keep:
        b["Description"] = PLACEHOLDER
        b["LogoPath"] = ""
    write(cfg.name, "breaches.json", json.dumps(keep, indent=1))


def rec_sec(f, cfg):
    ua = os.environ.get("SEC_USER_AGENT", "")
    if not ua:
        print("  SEC_USER_AGENT not set; skipping sec_edgar")
        return
    end = date.today()
    body = json.loads(
        f.get(
            cfg.url,
            params={
                "q": '"Item 1.05"',
                "forms": "8-K,8-K/A",
                "dateRange": "custom",
                "startdt": (end - timedelta(days=365)).isoformat(),
                "enddt": end.isoformat(),
            },
            headers={"User-Agent": ua},
        ).content
    )
    body["hits"]["hits"] = body["hits"]["hits"][:6]
    body.pop("aggregations", None)
    write(cfg.name, "search.json", json.dumps(body, indent=1))


def rec_hhs(f, cfg):
    from collectors.hhs_ocr import SourceCollector

    c = SourceCollector(cfg, since=date.today() - timedelta(days=730))
    csv_bytes = c.fetch(f)
    lines = csv_bytes.decode("utf-8-sig").splitlines()
    header, rows = lines[0], lines[1:]
    big = [r for r in rows if re.search(r'","(\d{7,})","', r)][:3]
    small = rows[:3]
    write(cfg.name, "report.csv", "\n".join([header, *big, *small]) + "\n")


def rec_vcdb(f, cfg):
    from collectors.vcdb import ZIP_URL, read_zip

    data = read_zip(f.get(ZIP_URL, max_bytes=30_000_000).content)
    yr = date.today().year

    def total(x):
        return ((x.get("attribute") or {}).get("confidentiality") or {}).get("data_total") or 0

    keep = [
        x
        for x in data
        if total(x) >= 1_000_000
        and ((x.get("timeline") or {}).get("incident") or {}).get("year", 0) >= yr - 1
    ][:3]
    keep += [x for x in data if 0 < total(x) < 1_000_000][:1]
    slim = []
    for x in keep:
        slim.append(
            {
                "incident_id": x["incident_id"],
                "victim": x.get("victim"),
                "timeline": {"incident": x["timeline"]["incident"]},
                "attribute": {"confidentiality": {"data_total": total(x)}},
                "plus": {k: x["plus"].get(k) for k in ("analysis_status", "created", "modified")},
                "reference": "",
                "summary": PLACEHOLDER,
            }
        )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("vcdb_1-of-1.json", json.dumps(slim))
    write(cfg.name, "vcdb.json.zip", buf.getvalue())


def main(argv: list[str]) -> None:
    _, configs = load_registry()
    by_name = {c.name: c for c in configs}
    wanted = set(argv) or set(by_name)
    state: dict = {}

    def go(name, fn, *args):
        if name not in wanted:
            return None
        cfg = by_name[name]
        print(f"- {name}")
        with Fetcher(cfg) as f:
            try:
                return fn(f, cfg, *args)
            except Exception as exc:
                print(f"  FAILED: {type(exc).__name__}: {exc}")
                return None

    state["cves"] = go("cisa_kev", rec_kev) or ["CVE-2021-44228"]
    go("nvd", rec_nvd, state["cves"])
    go("epss", rec_epss, state["cves"])
    ghsa = go("github_advisories", rec_ghsa) or []
    go("osv", rec_osv, ghsa)
    for name in ("cisa_advisories", "ncsc_uk", "cert_eu", "jpcert"):
        go(name, rec_feed, 12, False)
    go("enisa", rec_enisa)
    go("mitre_attack", rec_mitre)
    go("hibp", rec_hibp)
    go("sec_edgar", rec_sec)
    go("hhs_ocr", rec_hhs)
    go("vcdb", rec_vcdb)
    for cfg in configs:
        # outlets that do not allow reuse of their content have hand-written fixtures
        if cfg.tier == 3 and cfg.enabled and cfg.store_headline:
            go(cfg.name, rec_feed, 6, True)
    (OUT / "RECORDED_AT").write_text(datetime.now(UTC).isoformat(timespec="seconds") + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
