"""Parsing and normalization of CloudTrail records into a compact Event model."""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

# A source IP that is really an AWS service endpoint (service-initiated call).
_AWS_SOURCE_SUFFIX = ".amazonaws.com"
_AWS_SOURCE_LITERALS = {"AWS Internal", "aws-internal", ""}

# assumed-role session name that is an EC2 instance id, e.g. "i-0abc123def456".
_INSTANCE_SESSION_RE = re.compile(r"^i-[0-9a-f]{8,}$")

# Harvest-type API calls that read secret material.
_HARVEST_SECRET = {"GetSecretValue", "BatchGetSecretValue"}
_HARVEST_SSM_PARAM = {"GetParameter", "GetParameters", "GetParametersByPath"}
_HARVEST_USERDATA = {"DescribeInstanceAttribute"}

# Execute-type API calls that run code / commands.
_EXECUTE = {
    "SendCommand",  # ssm:SendCommand
    "UpdateFunctionCode",
    "UpdateFunctionCode20150331",
    "UpdateFunctionCode20150331v2",
    "StartSession",  # ssm:StartSession
}

# Recon fingerprint calls.
_RECON = {"GetCallerIdentity", "GetSessionToken"}


def parse_time(value: Any) -> dt.datetime | None:
    """Parse a CloudTrail eventTime into an aware UTC datetime, tolerantly."""
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def is_aws_source(ip: str, invoked_by: str = "", identity_type: str = "") -> bool:
    """True when the call originated from AWS itself, not an external client."""
    if invoked_by:
        return True
    if identity_type in {"AWSService", "AWSAccount"}:
        return True
    if ip is None:
        return True
    ip = ip.strip()
    if ip in _AWS_SOURCE_LITERALS:
        return True
    return ip.endswith(_AWS_SOURCE_SUFFIX)


def source_cidr(ip: str, v4_prefix: int = 24, v6_prefix: int = 48) -> str | None:
    """Return the /24 (v4) or /48 (v6) network for an IP, or None if not an IP."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    prefix = v4_prefix if addr.version == 4 else v6_prefix
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return str(net)


def normalize_ua(user_agent: str) -> str:
    """Reduce a user-agent string to a coarse family token for correlation."""
    if not user_agent:
        return ""
    ua = user_agent.strip()
    # The leading token up to the first space or slash is a good family key
    # (e.g. "aws-cli/2.15.0 Python/3.11 ..." -> "aws-cli", "Boto3/1.34 ..." -> "boto3").
    head = re.split(r"[\s/]", ua, maxsplit=1)[0]
    # CloudTrail often wraps the UA in brackets, e.g. "[boto3/1.0]" or
    # "[S3Console/0.4]"; strip surrounding punctuation so families normalize.
    head = head.strip("[](){}<>'\"")
    return head.lower()


@dataclass
class Event:
    """A single normalized CloudTrail event."""

    time: dt.datetime
    name: str
    event_source: str
    ip: str
    user_agent: str
    region: str
    account: str
    principal: str
    principal_type: str
    session_name: str
    event_id: str
    params: dict = field(default_factory=dict)
    invoked_by: str = ""

    @property
    def ua_family(self) -> str:
        return normalize_ua(self.user_agent)

    @property
    def is_aws_source(self) -> bool:
        return is_aws_source(self.ip, self.invoked_by, self.principal_type)

    @property
    def is_instance_session(self) -> bool:
        return bool(_INSTANCE_SESSION_RE.match(self.session_name))

    @property
    def is_recon(self) -> bool:
        return self.name in _RECON

    @property
    def is_execute(self) -> bool:
        return self.name in _EXECUTE

    @property
    def is_harvest(self) -> bool:
        if self.name in _HARVEST_SECRET:
            return True
        if self.name in _HARVEST_USERDATA:
            return str(self.params.get("attribute", "")).lower() == "userdata"
        if self.name in _HARVEST_SSM_PARAM:
            return _truthy(self.params.get("withDecryption"))
        return False

    @classmethod
    def from_record(cls, rec: dict) -> Event | None:
        """Build an Event from a CloudTrail record dict, or None if unusable."""
        if not isinstance(rec, dict):
            return None
        time = parse_time(rec.get("eventTime"))
        name = rec.get("eventName")
        if time is None or not name:
            return None

        ui = rec.get("userIdentity") or {}
        arn = ui.get("arn") or ""
        principal = arn or ui.get("userName") or ui.get("principalId") or "unknown"
        account = (
            rec.get("recipientAccountId")
            or ui.get("accountId")
            or (ui.get("sessionContext", {}).get("sessionIssuer", {}) or {}).get("accountId")
            or ""
        )
        session_name = ""
        if "assumed-role/" in arn:
            session_name = arn.rsplit("/", 1)[-1]

        params = rec.get("requestParameters") or {}
        if not isinstance(params, dict):
            params = {}

        return cls(
            time=time,
            name=name,
            event_source=rec.get("eventSource", ""),
            ip=rec.get("sourceIPAddress", ""),
            user_agent=rec.get("userAgent", ""),
            region=rec.get("awsRegion", ""),
            account=str(account),
            principal=principal,
            principal_type=ui.get("type", ""),
            session_name=session_name,
            event_id=rec.get("eventID", ""),
            params=params,
            invoked_by=ui.get("invokedBy") or "",
        )


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return bool(value)


def short_principal(principal: str) -> str:
    """A compact label for a principal ARN for timelines."""
    if not principal:
        return "unknown"
    if principal.startswith("arn:"):
        tail = principal.split(":", 5)[-1]  # resource part
        return tail
    return principal
