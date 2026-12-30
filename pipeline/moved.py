"""Old addresses of entries, so that links to them keep working.

An entry's id starts with the month the incident was disclosed, and the id is its address on the
site. When an earlier disclosure date is found the entry moves. data/moved_incidents.json then maps
the old id to the current one, and the site builds a page at the old address that forwards readers.
"""

from __future__ import annotations

import re
from pathlib import Path

from . import store

MOVED = "moved_incidents.json"
_ID = re.compile(r"[0-9]{4}-(0[1-9]|1[0-2])-[a-z0-9]+(-[a-z0-9]+)*")  # as in the schema


def load(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    moved = store.read_json(path).get("moved")
    if not isinstance(moved, dict):
        raise ValueError(f'{path.name}: expected {{"moved": {{"old id": "current id"}}}}')
    return moved


def update(moved: dict[str, str], renamed: dict[str, str], entries: dict[str, dict]) -> dict[str, str]:
    """Add a run's renames. Every old id leads straight to the current one, never through another."""
    out = {old: renamed.get(new, new) for old, new in moved.items()} | renamed
    return {old: new for old, new in sorted(out.items()) if old not in entries}  # moved back


def write(path: Path, moved: dict[str, str]) -> None:
    store.write_json(path, {"moved": moved})


def problems(moved: dict[str, str], entries: dict[str, dict]) -> list[str]:
    out = []
    for old, new in moved.items():
        if not _ID.fullmatch(old):
            out.append(f"{old}: not an entry id")
        elif old in entries:
            out.append(f"{old}: an entry has this id, so its page cannot forward to another")
        if not isinstance(new, str) or new not in entries:
            out.append(f"{old}: there is no entry {new}")
    return out
