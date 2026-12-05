"""Command-line interface for source-pivot."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .checks import Config, analyze
from .ingest import iter_events
from .report import render


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.readlines()
    except OSError as exc:
        raise SystemExit(f"error: cannot read {path}: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="source-pivot",
        description=(
            "Link many AWS identities and accounts back to one attacker source "
            "across principals, accounts and long time windows, from CloudTrail logs."
        ),
    )
    p.add_argument("paths", nargs="*", help="CloudTrail .json/.json.gz files or directories")
    p.add_argument("--stdin", action="store_true", help="also read CloudTrail JSON from stdin")
    p.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="output format (default: text)",
    )
    p.add_argument("--output", "-o", help="write to this file instead of stdout")
    p.add_argument("--window-days", type=int, default=30, help="sliding correlation window (days)")
    p.add_argument("--min-principals", type=int, default=3, help="SP-001 principal threshold")
    p.add_argument("--min-accounts", type=int, default=2, help="SP-001 account threshold")
    p.add_argument("--burst-threshold", type=int, default=20, help="SP-004 burst count")
    p.add_argument("--burst-window", type=int, default=5, help="SP-004 burst window (seconds)")
    p.add_argument(
        "--harvest-exec-window",
        type=int,
        default=300,
        help="SP-005 harvest->execute window (seconds)",
    )
    p.add_argument("--dormancy-days", type=int, default=7, help="SP-006 dormancy gap (days)")
    p.add_argument("--min-score", type=int, default=1, help="minimum score to report a source")
    p.add_argument("--allowlist", help="file of IPs/CIDRs to exclude (one per line, # comments)")
    p.add_argument(
        "--ioc",
        help="file of IPs/CIDRs; only these sources are reported, with full timelines",
    )
    p.add_argument("--version", action="version", version=f"source-pivot {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not args.paths and not args.stdin:
        build_parser().print_usage(sys.stderr)
        print("error: provide CloudTrail paths or --stdin", file=sys.stderr)
        return 2

    cfg = Config(
        window_days=args.window_days,
        min_principals=args.min_principals,
        min_accounts=args.min_accounts,
        burst_threshold=args.burst_threshold,
        burst_window_seconds=args.burst_window,
        harvest_exec_window_seconds=args.harvest_exec_window,
        dormancy_days=args.dormancy_days,
    )

    allowlist = _read_lines(args.allowlist) if args.allowlist else None
    ioc = _read_lines(args.ioc) if args.ioc else None

    events = list(iter_events(args.paths, use_stdin=args.stdin))
    results = analyze(events, cfg=cfg, allowlist=allowlist, ioc=ioc)

    # In IOC mode report every matched source; otherwise apply the score floor.
    if ioc is None:
        results = [r for r in results if r.score >= args.min_score]

    text = render(results, args.format)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text if text.endswith("\n") else text + "\n")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
            return 1
    else:
        print(text)

    # Exit 1 when something scored, so CI / cron can alert on it.
    return 1 if any(r.score > 0 for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
