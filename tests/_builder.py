"""Helpers for building synthetic CloudTrail records in tests."""

from __future__ import annotations

import datetime as dt
import gzip
import itertools
import json

BASE = dt.datetime(2026, 11, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
_counter = itertools.count(1)


def ts(days: float = 0, seconds: float = 0) -> str:
    when = BASE + dt.timedelta(days=days, seconds=seconds)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def assumed(role: str, session: str, account: str) -> str:
    return f"arn:aws:sts::{account}:assumed-role/{role}/{session}"


def record(
    name,
    ip,
    account="111111111111",
    principal="alice",
    ptype="IAMUser",
    ua="aws-cli/2.15.0 Python/3.11.6 Linux/6.1",
    region="us-east-1",
    params=None,
    time=None,
    invoked_by=None,
    event_source="sts.amazonaws.com",
):
    """Build one CloudTrail record dict."""
    ui = {"type": ptype, "accountId": account}
    if principal.startswith("arn:"):
        ui["arn"] = principal
    else:
        ui["userName"] = principal
        ui["arn"] = f"arn:aws:iam::{account}:user/{principal}"
    if invoked_by:
        ui["invokedBy"] = invoked_by
    rec = {
        "eventVersion": "1.08",
        "eventTime": time or ts(),
        "eventName": name,
        "eventSource": event_source,
        "sourceIPAddress": ip,
        "userAgent": ua,
        "awsRegion": region,
        "recipientAccountId": account,
        "userIdentity": ui,
        "eventID": f"evt-{next(_counter):06d}",
    }
    if params is not None:
        rec["requestParameters"] = params
    return rec


def write_cloudtrail(path, records, gz=False) -> str:
    """Write records to a CloudTrail-style {"Records": [...]} file; return the path."""
    blob = json.dumps({"Records": records}).encode("utf-8")
    full = str(path)
    if gz:
        if not full.endswith(".gz"):
            full += ".json.gz"
        with gzip.open(full, "wb") as fh:
            fh.write(blob)
    else:
        if not full.endswith(".json"):
            full += ".json"
        with open(full, "wb") as fh:
            fh.write(blob)
    return full


def elastic_case(ip="203.0.113.50"):
    """8 principals across 4 accounts from one external IP, with a 14-day gap.

    Principals are spread across distinct days so that NO 24-hour window holds
    >=3 principals or >=2 accounts -- a fixed 1-day window misses the pivot,
    while a 30-day window links all 8 into one source.
    """
    A = ["111111111111", "222222222222", "333333333333", "444444444444"]
    recs = []

    # Week 1: P1..P4, spaced 2 days apart (so NO 1-day window holds >=2 of them),
    # one account each. Recon + a secret read.
    for i, acct in enumerate(A):
        who = f"user{i + 1}"
        day = i * 2  # days 0, 2, 4, 6
        recs.append(record("GetCallerIdentity", ip, acct, who, time=ts(days=day, seconds=10)))
        recs.append(
            record(
                "GetSecretValue",
                ip,
                acct,
                who,
                time=ts(days=day, seconds=40),
                event_source="secretsmanager.amazonaws.com",
                params={"secretId": f"prod/db-{i}"},
            )
        )

    # 14-day gap (day 6 -> day 20), then week 3: P5..P8, spaced apart.
    # Day 20: instance-role session doing a userData burst (SP-002 + SP-004).
    sess = assumed("ec2-role", "i-0abc123def4567890", A[0])
    for k in range(22):
        recs.append(
            record(
                "DescribeInstanceAttribute",
                ip,
                A[0],
                sess,
                ptype="AssumedRole",
                ua="Boto3/1.34.0 md/Botocore#1.34.0",
                time=ts(days=20, seconds=k * 0.2),
                event_source="ec2.amazonaws.com",
                params={"attribute": "userData", "instanceId": f"i-0{k:015x}"},
            )
        )

    # Day 22: harvest -> execute within a minute (SP-005).
    recs.append(
        record(
            "GetParameter",
            ip,
            A[1],
            "user6",
            time=ts(days=22, seconds=5),
            event_source="ssm.amazonaws.com",
            params={"name": "/prod/key", "withDecryption": True},
        )
    )
    recs.append(
        record(
            "SendCommand",
            ip,
            A[1],
            "user6",
            time=ts(days=22, seconds=65),
            event_source="ssm.amazonaws.com",
            params={"documentName": "AWS-RunShellScript"},
        )
    )

    # Day 24 / 26: two more principals/accounts.
    recs.append(record("GetSecretValue", ip, A[2], "user7", time=ts(days=24, seconds=10),
                       event_source="secretsmanager.amazonaws.com", params={"secretId": "x"}))
    recs.append(record("GetCallerIdentity", ip, A[3], "user8", time=ts(days=26, seconds=10)))
    return recs


def benign_records():
    """AWS-service-initiated calls and a normal single external IP (no findings)."""
    recs = [
        # AWS service source -> excluded.
        record("AssumeRole", "config.amazonaws.com", invoked_by="config.amazonaws.com",
               ptype="AWSService", time=ts(days=1)),
        record("Decrypt", "cloudtrail.amazonaws.com", invoked_by="cloudtrail.amazonaws.com",
               ptype="AWSService", time=ts(days=1, seconds=5)),
        # One ordinary external user doing two reads from one account -> score 0.
        record("GetCallerIdentity", "198.51.100.10", "555555555555", "deploybot",
               time=ts(days=2)),
        record("DescribeInstances", "198.51.100.10", "555555555555", "deploybot",
               ptype="IAMUser", time=ts(days=2, seconds=30), event_source="ec2.amazonaws.com"),
    ]
    return recs
