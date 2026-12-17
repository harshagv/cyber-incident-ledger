"""MITRE ATT&CK (STIX 2.1) -> threat-actor and campaign enrichment.

Returns {"actors": [...], "campaigns": [...]}, each with name, aliases, the
ATT&CK id and the attack.mitre.org URL. The pipeline uses this index to
recognise group names in government advisories and to fill in aliases.
"""

from __future__ import annotations

from .base import Collector, FormatMismatch, clean_text, load_json, safe_url


def _ref(obj: dict) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), safe_url(ref.get("url"))
    return None, None


class SourceCollector(Collector):
    enrichment = True

    def parse(self, payload: bytes) -> dict:
        bundle = load_json(payload)
        if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
            raise FormatMismatch("ATT&CK data is not a STIX bundle")
        actors, campaigns = [], []
        for obj in bundle.get("objects") or []:
            kind = obj.get("type")
            if kind not in {"intrusion-set", "campaign"}:
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            attack_id, url = _ref(obj)
            name = clean_text(obj.get("name"), 80)
            if not name or not url:
                continue
            aliases = []
            for a in obj.get("aliases") or []:
                a = clean_text(a, 80)
                if a and a != name and a not in aliases:
                    aliases.append(a)
            rec = {"id": attack_id, "name": name, "aliases": aliases[:30], "url": url}
            if kind == "campaign":
                rec["first_seen"] = (obj.get("first_seen") or "")[:10] or None
                rec["last_seen"] = (obj.get("last_seen") or "")[:10] or None
                campaigns.append(rec)
            else:
                actors.append(rec)
        if not actors:
            raise FormatMismatch("ATT&CK bundle has no intrusion sets")
        return {"actors": actors, "campaigns": campaigns}
