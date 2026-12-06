"""Source-keyed cross-identity correlation checks (SP-001 .. SP-006) and scoring."""

from __future__ import annotations

import bisect
import datetime as dt
import ipaddress
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .model import Event, short_principal

# Weight each check contributes to a source's total score.
WEIGHTS = {
    "SP-001": 40,  # one source, many principals / accounts (the core pivot)
    "SP-002": 15,  # instance-role session used from a non-AWS IP
    "SP-003": 5,   # first-seen recon (GetCallerIdentity / GetSessionToken)
    "SP-004": 20,  # burst of credential/secret reads
    "SP-005": 30,  # harvest -> execute within minutes
    "SP-006": 15,  # dormancy then return (long-window link)
}

CHECK_TITLES = {
    "SP-001": "One source used many principals/accounts in the window",
    "SP-002": "EC2 instance-role session used from a non-AWS IP",
    "SP-003": "Recon fingerprint (GetCallerIdentity/GetSessionToken)",
    "SP-004": "Burst of credential/secret reads from one source",
    "SP-005": "Secret/credential harvest followed by execution",
    "SP-006": "Source went dormant then returned (long-window link)",
}


@dataclass
class Config:
    window_days: int = 30
    min_principals: int = 3
    min_accounts: int = 2
    burst_threshold: int = 20
    burst_window_seconds: int = 5
    harvest_exec_window_seconds: int = 300
    dormancy_days: int = 7


@dataclass
class Finding:
    check: str
    detail: str
    event_ids: list[str] = field(default_factory=list)

    @property
    def weight(self) -> int:
        return WEIGHTS.get(self.check, 0)


@dataclass
class SourceResult:
    source: str
    cidr: str | None
    ua_families: list[str]
    principals: list[str]
    accounts: list[str]
    events: list[Event]
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(f.weight for f in self.findings)

    @property
    def checks(self) -> list[str]:
        return sorted({f.check for f in self.findings})

    @property
    def first_seen(self) -> dt.datetime:
        return min(e.time for e in self.events)

    @property
    def last_seen(self) -> dt.datetime:
        return max(e.time for e in self.events)


def _max_distinct_in_window(
    events: list[Event], window: dt.timedelta, key: Callable[[Event], str]
) -> int:
    """Max number of distinct key() values seen within any sliding time window."""
    evs = sorted(events, key=lambda e: e.time)
    counts: dict[str, int] = defaultdict(int)
    distinct = 0
    best = 0
    left = 0
    for right in range(len(evs)):
        k = key(evs[right])
        if counts[k] == 0:
            distinct += 1
        counts[k] += 1
        while evs[right].time - evs[left].time > window:
            lk = key(evs[left])
            counts[lk] -= 1
            if counts[lk] == 0:
                distinct -= 1
            left += 1
        best = max(best, distinct)
    return best


def _distinct_in_window_members(
    events: list[Event], window: dt.timedelta, key: Callable[[Event], str], threshold: int
) -> list[str]:
    """Return the members present in the first window that reaches `threshold`."""
    evs = sorted(events, key=lambda e: e.time)
    counts: dict[str, int] = defaultdict(int)
    left = 0
    for right in range(len(evs)):
        counts[key(evs[right])] += 1
        while evs[right].time - evs[left].time > window:
            counts[key(evs[left])] -= 1
            if counts[key(evs[left])] == 0:
                del counts[key(evs[left])]
            left += 1
        present = [k for k, v in counts.items() if v > 0]
        if len(present) >= threshold:
            return sorted(present)
    return sorted({key(e) for e in evs})


def _check_sp001(events: list[Event], cfg: Config) -> Finding | None:
    window = dt.timedelta(days=cfg.window_days)
    max_principals = _max_distinct_in_window(events, window, lambda e: e.principal)
    max_accounts = _max_distinct_in_window(events, window, lambda e: e.account or "?")
    if max_principals >= cfg.min_principals or max_accounts >= cfg.min_accounts:
        detail = (
            f"up to {max_principals} distinct principals and {max_accounts} accounts "
            f"within a {cfg.window_days}-day window"
        )
        ids = [e.event_id for e in events if e.event_id][:50]
        return Finding("SP-001", detail, ids)
    return None


def _check_sp002(events: list[Event], cfg: Config) -> Finding | None:
    hits = [e for e in events if e.is_instance_session and not e.is_aws_source]
    if hits:
        sessions = sorted({e.session_name for e in hits})
        detail = f"instance-role session(s) {', '.join(sessions)} used from this source"
        return Finding("SP-002", detail, [e.event_id for e in hits if e.event_id][:50])
    return None


def _check_sp003(events: list[Event], cfg: Config) -> Finding | None:
    recon = [e for e in events if e.is_recon]
    principals = sorted({e.principal for e in recon})
    # A single principal doing GetCallerIdentity is normal; the fingerprint is
    # several distinct identities doing recon from the SAME source.
    if len(principals) >= 2:
        labels = sorted({short_principal(e.principal) for e in recon})
        detail = f"recon calls by {len(principals)} distinct principals: {', '.join(labels[:5])}"
        return Finding("SP-003", detail, [e.event_id for e in recon if e.event_id][:50])
    return None


def _check_sp004(events: list[Event], cfg: Config) -> Finding | None:
    harvest = sorted((e for e in events if e.is_harvest), key=lambda e: e.time)
    if len(harvest) < cfg.burst_threshold:
        return None
    window = dt.timedelta(seconds=cfg.burst_window_seconds)
    left = 0
    for right in range(len(harvest)):
        while harvest[right].time - harvest[left].time > window:
            left += 1
        count = right - left + 1
        if count >= cfg.burst_threshold:
            burst = harvest[left : right + 1]
            detail = (
                f"{count} secret/credential reads within "
                f"{cfg.burst_window_seconds}s (e.g. {burst[0].name})"
            )
            return Finding("SP-004", detail, [e.event_id for e in burst if e.event_id][:50])
    return None


def _check_sp005(events: list[Event], cfg: Config) -> Finding | None:
    # Only sort the (usually small) harvest/execute subsets, not every event —
    # a single-identity source can have millions of unrelated events.
    harvests = sorted((e for e in events if e.is_harvest), key=lambda e: e.time)
    executes = sorted((e for e in events if e.is_execute), key=lambda e: e.time)
    if not harvests or not executes:
        return None
    window = dt.timedelta(seconds=cfg.harvest_exec_window_seconds)
    htimes = [h.time for h in harvests]
    for x in executes:
        # earliest harvest at/after (x - window); if it's also <= x, it's a hit.
        i = bisect.bisect_left(htimes, x.time - window)
        if i < len(htimes) and htimes[i] <= x.time:
            h = harvests[i]
            delta = int((x.time - h.time).total_seconds())
            detail = (
                f"{h.name} then {x.name} within {delta}s "
                f"(<= {cfg.harvest_exec_window_seconds}s)"
            )
            ids = [eid for eid in (h.event_id, x.event_id) if eid]
            return Finding("SP-005", detail, ids)
    return None


def _check_sp006(events: list[Event], cfg: Config, already_flagged: bool) -> Finding | None:
    if not already_flagged:
        return None
    times = sorted(e.time for e in events)
    max_gap = dt.timedelta(0)
    for a, b in zip(times, times[1:], strict=False):
        max_gap = max(max_gap, b - a)
    if max_gap >= dt.timedelta(days=cfg.dormancy_days):
        detail = (
            f"source silent for {max_gap.days} days then active again "
            f"(>= {cfg.dormancy_days}-day gap bridged)"
        )
        return Finding("SP-006", detail)
    return None


def _ip_in_allowlist(ip: str, networks: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _parse_allowlist(entries: Iterable[str]) -> list:
    nets = []
    for raw in entries:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            continue
    return nets


def analyze(
    events: Iterable[Event],
    cfg: Config | None = None,
    allowlist: Iterable[str] | None = None,
    ioc: Iterable[str] | None = None,
) -> list[SourceResult]:
    """Group events by source IP and run all checks, returning ranked results.

    - AWS-service sources are always excluded.
    - allowlist IPs/CIDRs are excluded.
    - if `ioc` is given, only sources matching those IPs/CIDRs are returned, each
      with a full timeline even if no check fires.
    """
    cfg = cfg or Config()
    allow_nets = _parse_allowlist(allowlist or [])
    ioc_nets = _parse_allowlist(ioc or []) if ioc else None

    by_source: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if ev.is_aws_source:
            continue
        if allow_nets and _ip_in_allowlist(ev.ip, allow_nets):
            continue
        if ioc_nets is not None and not _ip_in_allowlist(ev.ip, ioc_nets):
            continue
        by_source[ev.ip].append(ev)

    results: list[SourceResult] = []
    for ip, evs in by_source.items():
        result = SourceResult(
            source=ip,
            cidr=_cidr_of(ip),
            ua_families=sorted({e.ua_family for e in evs if e.ua_family}),
            principals=sorted({e.principal for e in evs}),
            accounts=sorted({e.account for e in evs if e.account}),
            events=sorted(evs, key=lambda e: e.time),
        )
        for fn in (_check_sp001, _check_sp002, _check_sp003, _check_sp004, _check_sp005):
            finding = fn(evs, cfg)
            if finding is not None:
                result.findings.append(finding)
        already = any(f.check in {"SP-001", "SP-002", "SP-004", "SP-005"} for f in result.findings)
        sp006 = _check_sp006(evs, cfg, already)
        if sp006 is not None:
            result.findings.append(sp006)
        results.append(result)

    results.sort(key=lambda r: (r.score, len(r.events)), reverse=True)
    return results


def _cidr_of(ip: str) -> str | None:
    from .model import source_cidr

    return source_cidr(ip)
