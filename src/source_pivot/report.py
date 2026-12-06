"""Render analysis results as text, JSON, or a Markdown incident timeline."""

from __future__ import annotations

import json
from collections.abc import Iterable

from .checks import CHECK_TITLES, SourceResult
from .model import short_principal


def _fmt_time(ev_time) -> str:
    return ev_time.strftime("%Y-%m-%dT%H:%M:%SZ")


def to_json(results: Iterable[SourceResult]) -> str:
    out = []
    for r in results:
        out.append(
            {
                "source": r.source,
                "cidr": r.cidr,
                "score": r.score,
                "checks": r.checks,
                "ua_families": r.ua_families,
                "principals": r.principals,
                "accounts": r.accounts,
                "first_seen": _fmt_time(r.first_seen),
                "last_seen": _fmt_time(r.last_seen),
                "event_count": len(r.events),
                "timeline": [
                    {
                        "time": _fmt_time(e.time),
                        "account": e.account,
                        "principal": short_principal(e.principal),
                        "name": e.name,
                        "region": e.region,
                        "event_id": e.event_id,
                    }
                    for e in r.events
                ],
                "findings": [
                    {
                        "check": f.check,
                        "title": CHECK_TITLES.get(f.check, ""),
                        "weight": f.weight,
                        "detail": f.detail,
                        "event_ids": f.event_ids,
                    }
                    for f in r.findings
                ],
            }
        )
    return json.dumps(out, indent=2)


def to_text(results: Iterable[SourceResult]) -> str:
    results = list(results)
    lines = []
    if not results:
        return "No external sources with findings.\n"
    lines.append(f"{len(results)} source(s), ranked by score:\n")
    for rank, r in enumerate(results, 1):
        lines.append(
            f"[{rank}] {r.source}  score={r.score}  "
            f"checks={','.join(r.checks) or '-'}  "
            f"principals={len(r.principals)}  accounts={len(r.accounts)}  "
            f"events={len(r.events)}"
        )
        lines.append(f"    cidr={r.cidr}  ua={','.join(r.ua_families) or '-'}")
        lines.append(f"    seen {_fmt_time(r.first_seen)} .. {_fmt_time(r.last_seen)}")
        for f in r.findings:
            lines.append(f"    - {f.check} ({f.weight}): {f.detail}")
        lines.append("")
    return "\n".join(lines)


def to_markdown(results: Iterable[SourceResult]) -> str:
    results = list(results)
    out = ["# source-pivot incident timeline\n"]
    if not results:
        out.append("_No external sources with findings._\n")
        return "\n".join(out)

    out.append("## Ranked sources\n")
    out.append("| Rank | Source | CIDR | Score | Checks | Principals | Accounts | Events |")
    out.append("|-----:|--------|------|------:|--------|-----------:|---------:|-------:|")
    for rank, r in enumerate(results, 1):
        out.append(
            f"| {rank} | `{r.source}` | `{r.cidr}` | {r.score} | "
            f"{', '.join(r.checks) or '-'} | {len(r.principals)} | "
            f"{len(r.accounts)} | {len(r.events)} |"
        )
    out.append("")

    for rank, r in enumerate(results, 1):
        out.append(f"## [{rank}] `{r.source}` — score {r.score}\n")
        out.append(
            f"- First seen: {_fmt_time(r.first_seen)}  ·  Last seen: {_fmt_time(r.last_seen)}"
        )
        out.append(f"- User-agent families: {', '.join(r.ua_families) or '-'}")
        out.append(f"- Accounts: {', '.join(r.accounts) or '-'}\n")
        if r.findings:
            out.append("### Findings")
            for f in r.findings:
                title = CHECK_TITLES.get(f.check, "")
                out.append(f"- **{f.check}** ({f.weight}) — {title}: {f.detail}")
            out.append("")
        out.append("### Timeline")
        out.append("| Time | Account | Principal | Event | Region | eventID |")
        out.append("|------|---------|-----------|-------|--------|---------|")
        for e in r.events:
            out.append(
                f"| {_fmt_time(e.time)} | {e.account or '-'} | "
                f"`{short_principal(e.principal)}` | {e.name} | {e.region or '-'} | "
                f"`{e.event_id or '-'}` |"
            )
        out.append("")
    return "\n".join(out)


def render(results: Iterable[SourceResult], fmt: str) -> str:
    if fmt == "json":
        return to_json(results)
    if fmt == "markdown":
        return to_markdown(results)
    return to_text(results)
