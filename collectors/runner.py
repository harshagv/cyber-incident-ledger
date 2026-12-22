"""Load config/sources.yaml and run collectors concurrently.

Phase A runs every primary / corroboration / discovery collector plus the
enrichers that need no input (NVD's KEV window, MITRE ATT&CK). Phase B runs
the enrichers that need Phase A's output (EPSS for every CVE found, OSV for
every GitHub advisory id).

Each collector has its own timeouts, retries and rate limit (collectors/base.py).
A collector that fails is reported in the health list; the run continues.
"""

from __future__ import annotations

import importlib
import logging
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

import yaml

from .base import Collector, CollectorResult, SourceConfig

log = logging.getLogger("collectors")

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "config" / "sources.yaml"
PHASE_B = {"epss", "osv"}
PER_SOURCE_WALL_SECONDS = 600
ENV_KEYS = ("NVD_API_KEY", "GITHUB_TOKEN", "SEC_USER_AGENT")


def load_registry(path: Path = REGISTRY) -> tuple[dict, list[SourceConfig]]:
    raw = yaml.safe_load(path.read_text())
    defaults = raw.get("defaults") or {}
    return defaults, [SourceConfig.from_registry(s, defaults) for s in raw["sources"]]


def collector_for(config: SourceConfig, **kw) -> Collector:
    module = importlib.import_module(config.parser)
    cls = module.SourceCollector
    return cls(config, **kw)


@dataclass
class RunOutput:
    results: dict[str, CollectorResult] = field(default_factory=dict)

    @property
    def candidates(self):
        return [c for r in self.results.values() for c in r.candidates]

    def enrichment(self, name: str):
        r = self.results.get(name)
        return r.enrichment if r and r.status == "ok" else None

    def health(self) -> list[dict]:
        return [r.health() for r in self.results.values()]


def run_collectors(
    *,
    since: date,
    now: datetime,
    only: set[str] | None = None,
    context: dict | None = None,
    max_workers: int = 8,
    registry: Path = REGISTRY,
) -> RunOutput:
    _defaults, configs = load_registry(registry)
    if only:
        configs = [c for c in configs if c.name in only]
    env = {k: os.environ.get(k, "") for k in ENV_KEYS}
    out = RunOutput()
    context = dict(context or {})

    def _run(phase: list[SourceConfig], ctx: dict):
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                pool.submit(collector_for(cfg, since=since, now=now, env=env).collect, ctx): cfg
                for cfg in phase
            }
            for fut in as_completed(futures, timeout=PER_SOURCE_WALL_SECONDS + 60):
                cfg = futures[fut]
                try:
                    res = fut.result(timeout=PER_SOURCE_WALL_SECONDS)
                except FutureTimeout:
                    res = CollectorResult(cfg.name, cfg.tier, "failed", error="wall-clock timeout")
                out.results[cfg.name] = res
                log.info(
                    "%-18s %-8s %4d candidates  %s",
                    cfg.name,
                    res.status,
                    len(res.candidates),
                    res.error or "",
                )

    _run([c for c in configs if c.name not in PHASE_B], context)
    found = out.candidates
    context["cves"] = sorted({cve for c in found for cve in c.cves} | set(context.get("extra_cves", [])))
    context["ghsa_ids"] = sorted({c.signals["ghsa"] for c in found if c.signals.get("ghsa")})
    _run([c for c in configs if c.name in PHASE_B], context)
    return out
