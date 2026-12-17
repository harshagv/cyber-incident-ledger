"""'Widely deployed product' matching (criterion C2 and the scoring factor)."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml

LIST = Path(__file__).with_name("widely_deployed.yaml")


@lru_cache(maxsize=1)
def _entries() -> list[tuple[str, list[re.Pattern | None]]]:
    data = yaml.safe_load(LIST.read_text())
    out = []
    for e in data["entries"]:
        pats = [None if p == "*" else re.compile(p, re.I) for p in e["products"]]
        out.append((e["vendor"].lower(), pats))
    return out


def is_widely_deployed(vendor: str, product: str) -> bool:
    v = (vendor or "").strip().lower()
    for name, pats in _entries():
        if v == name and any(p is None or p.search(product or "") for p in pats):
            return True
    return False


def any_widely_deployed(products: list[dict]) -> bool:
    return any(is_widely_deployed(p.get("vendor", ""), p.get("product", "")) for p in products or [])
