from __future__ import annotations

import json

from _builder import assumed, benign_records, record, ts

from source_pivot.checks import Config, analyze

IP = "203.0.113.50"


def _analyze(records, **cfg_kw):
    events = [e for r in records if (e := _ev(r))]
    return analyze(events, cfg=Config(**cfg_kw))


def _ev(rec):
    from source_pivot.model import Event

    return Event.from_record(rec)


def _result_for(results, ip):
    for r in results:
        if r.source == ip:
            return r
    return None


def test_sp001_many_principals_one_source():
    recs = [
        record("ListBuckets", IP, "111111111111", "a", time=ts(days=0)),
        record("ListBuckets", IP, "111111111111", "b", time=ts(days=1)),
        record("ListBuckets", IP, "111111111111", "c", time=ts(days=2)),
    ]
    r = _result_for(_analyze(recs), IP)
    assert "SP-001" in r.checks


def test_sp001_two_accounts_fires():
    recs = [
        record("ListBuckets", IP, "111111111111", "a", time=ts(days=0)),
        record("ListBuckets", IP, "222222222222", "a", time=ts(days=1)),
    ]
    r = _result_for(_analyze(recs), IP)
    assert "SP-001" in r.checks  # 2 accounts >= min_accounts


def test_sp002_instance_session_from_external_ip():
    sess = assumed("role", "i-0abc12345678", "111111111111")
    recs = [record("DescribeInstances", IP, "111111111111", sess, ptype="AssumedRole",
                   time=ts(days=0))]
    r = _result_for(_analyze(recs), IP)
    assert "SP-002" in r.checks


def test_sp004_burst():
    recs = [
        record("GetSecretValue", IP, "111111111111", "a",
               event_source="secretsmanager.amazonaws.com",
               params={"secretId": str(k)}, time=ts(days=0, seconds=k * 0.1))
        for k in range(25)
    ]
    r = _result_for(_analyze(recs), IP)
    assert "SP-004" in r.checks


def test_sp004_not_fired_when_spread_out():
    recs = [
        record("GetSecretValue", IP, "111111111111", "a",
               event_source="secretsmanager.amazonaws.com",
               params={"secretId": str(k)}, time=ts(days=0, seconds=k * 60))
        for k in range(25)
    ]
    r = _result_for(_analyze(recs), IP)
    assert "SP-004" not in r.checks  # spread over 25 minutes, not a 5s burst


def test_sp005_harvest_then_execute():
    recs = [
        record("GetSecretValue", IP, "111111111111", "a",
               event_source="secretsmanager.amazonaws.com",
               params={"secretId": "x"}, time=ts(days=0, seconds=0)),
        record("SendCommand", IP, "111111111111", "a",
               event_source="ssm.amazonaws.com", time=ts(days=0, seconds=120)),
    ]
    r = _result_for(_analyze(recs), IP)
    assert "SP-005" in r.checks


def test_sp005_not_fired_when_too_far_apart():
    recs = [
        record("GetSecretValue", IP, "111111111111", "a",
               event_source="secretsmanager.amazonaws.com",
               params={"secretId": "x"}, time=ts(days=0, seconds=0)),
        record("SendCommand", IP, "111111111111", "a",
               event_source="ssm.amazonaws.com", time=ts(days=0, seconds=3600)),
    ]
    r = _result_for(_analyze(recs), IP)
    assert "SP-005" not in r.checks


def test_aws_and_allowlist_excluded():
    recs = benign_records()
    results = analyze([_ev(r) for r in recs])
    # deploybot IP present but score 0; AWS-service sources absent entirely.
    assert all(r.source != "config.amazonaws.com" for r in results)
    deploy = _result_for(results, "198.51.100.10")
    assert deploy is not None
    assert deploy.score == 0

    # Allowlisting the deploybot IP removes it.
    results2 = analyze([_ev(r) for r in recs], allowlist=["198.51.100.10"])
    assert _result_for(results2, "198.51.100.10") is None


def test_ioc_mode_only_matches_listed_sources():
    recs = [
        record("ListBuckets", IP, "111111111111", "a", time=ts(days=0)),
        record("ListBuckets", "198.51.100.10", "111111111111", "a", time=ts(days=0)),
    ]
    results = analyze([_ev(r) for r in recs], ioc=["203.0.113.0/24"])
    assert len(results) == 1
    assert results[0].source == IP


def test_json_render_roundtrips():
    from source_pivot.report import to_json

    recs = [record("ListBuckets", IP, "111111111111", c, time=ts(days=i))
            for i, c in enumerate(["a", "b", "c"])]
    results = analyze([_ev(r) for r in recs])
    data = json.loads(to_json(results))
    assert data[0]["source"] == IP
    assert "SP-001" in data[0]["checks"]
    assert len(data[0]["timeline"]) == 3
    assert data[0]["timeline"][0]["name"] == "ListBuckets"
