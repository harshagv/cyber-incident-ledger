"""Build a RunOutput from the recorded fixtures, without touching the network."""

from __future__ import annotations

from dataclasses import replace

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
        assert c.enrichment == (name in ENRICHERS)
        # everything but the download runs as it does in a real run, counters included
        # parsers of disabled sources, and of those read by hand, are tested too
        c.config = replace(cfg, enabled=True, by_hand=None)
        c.fetch = lambda fetcher, payload=payload: payload
        c.extra_headers = dict
        run.results[name] = res = c.collect(c.context)
        assert res.status == "ok", f"{name}: {res.error}"
    if news_extra is not None:
        for outlet in ("bleepingcomputer", "the_record"):
            run.results[outlet].candidates += make(outlet).parse(news_extra)
    return run
