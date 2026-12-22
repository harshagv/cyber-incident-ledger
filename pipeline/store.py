"""Read and write incident YAML files under data/incidents/YYYY/<id>.yaml."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

from .normalise import ordered

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
INCIDENTS = DATA / "incidents"
LEDGER_CONFIG = Path("config") / "ledger.yaml"  # output settings, relative to the project root


class _Dumper(yaml.SafeDumper):
    pass


def _str_rep(dumper, value: str):
    style = ">" if len(value) > 90 and "\n" not in value else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


_Dumper.add_representer(str, _str_rep)


def _plain(value):
    """YAML turns 2024-06-01 into a date; the pipeline works with ISO strings."""
    if isinstance(value, datetime):
        value = value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
        return value.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def path_for(inc: dict, root: Path = INCIDENTS) -> Path:
    return root / inc["id"][:4] / f"{inc['id']}.yaml"


def load_file(path: Path) -> dict:
    return _plain(yaml.safe_load(path.read_text(encoding="utf-8")))


def load_all(root: Path = INCIDENTS) -> dict[str, dict]:
    out = {}
    for path in sorted(root.glob("*/*.yaml")):
        inc = load_file(path)
        out[inc["id"]] = inc
    return out


def dump(inc: dict) -> str:
    # Dates are written quoted so a round trip keeps them as strings.
    return yaml.dump(
        ordered(inc), Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100, default_flow_style=False
    )


def write(inc: dict, root: Path = INCIDENTS) -> Path:
    path = path_for(inc, root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dump(inc), encoding="utf-8")
    return path


def remove(entry_id: str, root: Path = INCIDENTS) -> None:
    path = root / entry_id[:4] / f"{entry_id}.yaml"
    if path.exists():
        path.unlink()


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")


def read_json(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}
