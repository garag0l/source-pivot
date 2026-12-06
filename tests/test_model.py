from __future__ import annotations

import datetime as dt

from _builder import record

from source_pivot.model import (
    Event,
    is_aws_source,
    normalize_ua,
    parse_time,
    short_principal,
    source_cidr,
)


def test_parse_time_z_and_offset():
    a = parse_time("2026-11-01T00:00:00Z")
    assert a == dt.datetime(2026, 11, 1, tzinfo=dt.timezone.utc)
    b = parse_time("2026-11-01T02:00:00+02:00")
    assert b == dt.datetime(2026, 11, 1, 0, 0, tzinfo=dt.timezone.utc)
    assert parse_time("not-a-time") is None
    assert parse_time(None) is None


def test_source_cidr():
    assert source_cidr("203.0.113.50") == "203.0.113.0/24"
    assert source_cidr("2001:db8::1") == "2001:db8::/48"
    assert source_cidr("ec2.amazonaws.com") is None


def test_normalize_ua():
    assert normalize_ua("aws-cli/2.15.0 Python/3.11") == "aws-cli"
    assert normalize_ua("Boto3/1.34 md/Botocore#1.34") == "boto3"
    assert normalize_ua("") == ""
    # CloudTrail wraps UAs in brackets, e.g. flaws.cloud logs.
    assert normalize_ua("[boto3/1.0]") == "boto3"
    assert normalize_ua("[S3Console/0.4]") == "s3console"


def test_is_aws_source():
    assert is_aws_source("ec2.amazonaws.com")
    assert is_aws_source("AWS Internal")
    assert is_aws_source("10.0.0.1", invoked_by="ssm.amazonaws.com")
    assert is_aws_source("", identity_type="AWSService")
    assert not is_aws_source("203.0.113.5")


def test_event_from_record_and_properties():
    rec = record(
        "GetParameter",
        "203.0.113.50",
        "111111111111",
        "arn:aws:sts::111111111111:assumed-role/ec2-role/i-0abc123def4567890",
        ptype="AssumedRole",
        params={"withDecryption": True, "name": "/p"},
        event_source="ssm.amazonaws.com",
    )
    ev = Event.from_record(rec)
    assert ev is not None
    assert ev.name == "GetParameter"
    assert ev.account == "111111111111"
    assert ev.session_name == "i-0abc123def4567890"
    assert ev.is_instance_session
    assert ev.is_harvest  # GetParameter with withDecryption
    assert not ev.is_aws_source


def test_event_from_record_rejects_junk():
    assert Event.from_record({}) is None
    assert Event.from_record({"eventName": "X"}) is None  # no time
    assert Event.from_record("nope") is None


def test_harvest_userdata_requires_attribute():
    yes = Event.from_record(record("DescribeInstanceAttribute", "203.0.113.50",
                                   params={"attribute": "userData"}))
    no = Event.from_record(record("DescribeInstanceAttribute", "203.0.113.50",
                                  params={"attribute": "disableApiStop"}))
    assert yes.is_harvest
    assert not no.is_harvest


def test_short_principal():
    assert short_principal("arn:aws:iam::111111111111:user/alice") == "user/alice"
    assert short_principal("bob") == "bob"
    assert short_principal("") == "unknown"
