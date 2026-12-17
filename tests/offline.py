"""Build a RunOutput from the recorded fixtures, without touching the network."""

from __future__ import annotations

from conftest import CONFIGS, make
from test_collectors import ENRICHERS, PAYLOADS

from collectors.base import CollectorResult
from collectors.runner import RunOutput


def offline_run(skip: set[str] = frozenset(), news_extra: bytes | None = None) -> RunOutput:
    run = RunOutput()
    for name, cfg in CONFIGS.items():
        if name in skip:
            continue
        payload = PAYLOADS[name]()
        if payload is None:
            run.results[name] = CollectorResult(name, cfg.tier, "disabled", error=cfg.disabled_reason)
            continue
        c = make(name)
        parsed = c.parse(payload)
        res = CollectorResult(name, cfg.tier, "ok")
        if name in ENRICHERS:
            res.enrichment = parsed
        else:
            res.candidates = parsed
        run.results[name] = res
    if news_extra is not None:
        for outlet in ("bleepingcomputer", "the_record"):
            run.results[outlet].candidates += make(outlet).parse(news_extra)
    return run
