from __future__ import annotations

import socket
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from collectors.runner import collector_for, load_registry

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "sources"
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
SINCE = date(2024, 12, 17)

_, _CONFIGS = load_registry()
CONFIGS = {c.name: c for c in _CONFIGS}


def make(
    name: str, since: date = SINCE, now: datetime = NOW, env: dict | None = None, context: dict | None = None
):
    c = collector_for(CONFIGS[name], since=since, now=now, env=env or {})
    c.context = context or {}
    return c


class Edgar:
    """The SEC's search as it answered on 31 December 2026, saved from the real service.

    Asked for forms "8-K,8-K/A" it returns amended filings only; asked for "8-K" it returns both.
    """

    def __init__(self):
        self.asked = []

    def get(self, url, params=None):
        self.asked.append(params)
        saved = "search.json" if "8-K/A" in params["forms"] else "search_8k.json"
        return type("Response", (), {"content": fixture_bytes("sec_edgar", saved)})


def sec_filings(now: datetime) -> tuple:
    c = make("sec_edgar", now=now, env={"SEC_USER_AGENT": "example-ledger security@example.org"})
    return c, c.parse(c.fetch(Edgar()))


def fixture_bytes(*parts: str) -> bytes:
    return FIX.joinpath(*parts).read_bytes()


@pytest.fixture
def configs():
    return CONFIGS


class NetworkBlocked(RuntimeError):
    pass


@pytest.fixture(autouse=True)
def not_on_github(monkeypatch):
    """Runs started by a test must not write to CI's own summary page or call a model."""
    for name in ("GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "ENABLE_AI_TRIAGE", "ENABLE_LLM_SUMMARY"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """The suite runs offline against fixtures: any real connection or DNS lookup fails loudly."""

    def refuse(*args, **kwargs):
        raise NetworkBlocked("tests must not use the network; record a fixture instead")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
