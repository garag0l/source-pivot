"""The headline validation: the Elastic CyberStrikeAI-shaped intrusion.

One external source, 8 principals across 4 accounts, a 14-day gap. A 30-day
sliding window must link it all into ONE top-ranked source; a fixed 1-day
window must miss the cross-identity pivot (SP-001).
"""

from __future__ import annotations

from _builder import benign_records, elastic_case

from source_pivot.checks import Config, analyze
from source_pivot.model import Event

IP = "203.0.113.50"


def _events(records):
    return [e for r in records if (e := Event.from_record(r)) is not None]


def test_elastic_case_links_into_one_top_source():
    records = elastic_case(IP) + benign_records()
    results = analyze(_events(records), cfg=Config())

    assert results, "expected at least one source"
    top = results[0]
    assert top.source == IP, "attacker source should rank first"
    assert len(top.principals) == 8
    assert len(top.accounts) == 4

    checks = set(top.checks)
    # The whole chain should surface.
    for expected in {"SP-001", "SP-002", "SP-004", "SP-005", "SP-006"}:
        assert expected in checks, f"{expected} missing (got {sorted(checks)})"

    # Benign deploybot (single identity) must rank below and score 0.
    deploy = next((r for r in results if r.source == "198.51.100.10"), None)
    assert deploy is not None and deploy.score == 0
    assert top.score > deploy.score


def test_fixed_one_day_window_misses_the_pivot():
    records = elastic_case(IP)
    results = analyze(_events(records), cfg=Config(window_days=1))
    top = next(r for r in results if r.source == IP)
    # SP-001 is the cross-identity correlation; a 1-day window can't see it here.
    assert "SP-001" not in top.checks
    # But the 30-day window does.
    results30 = analyze(_events(records), cfg=Config(window_days=30))
    top30 = next(r for r in results30 if r.source == IP)
    assert "SP-001" in top30.checks


def test_dormancy_requires_the_gap():
    # Without a >=7-day gap, SP-006 should not fire even with the same volume.
    records = elastic_case(IP)
    # Shrink dormancy threshold above the 14-day gap -> should not fire.
    results = analyze(_events(records), cfg=Config(dormancy_days=30))
    top = next(r for r in results if r.source == IP)
    assert "SP-006" not in top.checks
    # Default 7-day threshold -> fires (14-day gap present).
    results2 = analyze(_events(records), cfg=Config(dormancy_days=7))
    top2 = next(r for r in results2 if r.source == IP)
    assert "SP-006" in top2.checks


def test_clean_fixture_has_no_scoring_sources():
    results = analyze(_events(benign_records()), cfg=Config())
    assert all(r.score == 0 for r in results)
