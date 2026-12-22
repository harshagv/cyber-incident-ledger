"""Schema tests: the schema is well-formed, accepts a good entry and rejects bad ones."""

import copy
import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schema" / "incident.schema.json").read_text())
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
FIXTURES = ROOT / "tests" / "fixtures" / "schema"


def load(name: str) -> dict:
    # YAML dates load as datetime.date; the pipeline serialises to JSON types first.
    return json.loads(json.dumps(yaml.safe_load((FIXTURES / name).read_text()), default=str))


def errors(doc: dict) -> list[str]:
    return [e.message for e in VALIDATOR.iter_errors(doc)]


def test_schema_is_valid_draft_2020_12():
    Draft202012Validator.check_schema(SCHEMA)


def test_valid_fixture_passes():
    assert errors(load("valid_log4shell.yaml")) == []


@pytest.fixture
def doc():
    return copy.deepcopy(load("valid_log4shell.yaml"))


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (["id"], "Log4Shell"),  # not a slug
        (["id"], "2021-13-log4shell"),  # month 13
        (["date_disclosed"], "2021-12"),  # must be a full date
        (["date_occurred"], "Dec 2021"),
        (["severity"], "severe"),
        (["status"], "rumoured"),
        (["criteria_met"], ["C9"]),
        (["criteria_met"], []),
        (["incident_types"], ["hacking"]),
        (["cves"], ["CVE-21-44228"]),
        (["mitre_attack"], ["T190"]),
        (["records_affected"], -5),
        (["sources"], []),
        (["sources", 0, "url"], "javascript:alert(1)"),
        (["sources", 0, "url"], "ftp://example.org/x"),
        (["sources", 0, "tier"], 4),
        (["title"], "<script>alert(1)</script> title"),
        (["impact_summary"], "word " * 51),  # over 50 words
        (["victims", 0, "country_iso2"], "aus"),
        (["unexpected_field"], "x"),
    ],
)
def test_bad_values_rejected(doc, path, value):
    target = doc
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    assert errors(doc), f"expected {path}={value!r} to be rejected"


def test_confirmed_needs_tier_1_or_2(doc):
    for s in doc["sources"]:
        s["tier"], s["kind"] = 3, "news"
    assert errors(doc)
    doc["status"] = "alleged"
    assert errors(doc) == []


def test_confirmed_cannot_rest_on_leak_site_tracker(doc):
    doc["sources"] = [dict(doc["sources"][0], tier=2, kind="leak-site-tracker")]
    assert errors(doc)


def test_c1_needs_a_million_records(doc):
    doc["criteria_met"] = ["C1"]
    doc["records_affected"] = 999_999
    assert errors(doc)
    doc["records_affected"] = 1_000_000
    assert errors(doc) == []


def test_c2_needs_a_cve(doc):
    doc["cves"] = []
    assert errors(doc)


def test_c4_needs_supply_chain_type(doc):
    doc["criteria_met"] = ["C4"]
    assert errors(doc)
    doc["incident_types"].append("supply-chain")
    assert errors(doc) == []


def test_c6_needs_a_threat_actor(doc):
    doc["criteria_met"] = ["C6"]
    assert errors(doc)


def test_sources_yaml_is_well_formed():
    reg = yaml.safe_load((ROOT / "config" / "sources.yaml").read_text())
    names = [s["name"] for s in reg["sources"]]
    assert len(names) == len(set(names))
    required = {
        "name",
        "title",
        "tier",
        "url",
        "type",
        "format",
        "parser",
        "role",
        "rate_limit",
        "needs_key",
        "enabled",
        "terms_url",
    }
    for s in reg["sources"]:
        assert required <= s.keys(), s["name"]
        assert s["type"] in {"json-api", "rss", "git", "html"}, s["name"]
        assert s["tier"] in {1, 2, 3}, s["name"]
        assert s["url"].startswith("https://"), s["name"]
        if not s["enabled"]:
            assert s.get("disabled_reason"), f"{s['name']} disabled without a reason"
