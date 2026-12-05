# source-pivot

**Link many AWS identities and accounts back to one attacker source — across principals, accounts, and weeks.**

Most CloudTrail detection groups activity by **principal** or **session**. Real
multi-credential intrusions hide in the orthogonal axis: *one source* (an IP, a
/24, a user-agent family) driving **many unrelated identities across several
accounts, sometimes with multi-week gaps**. `source-pivot` is a small, dependency-free
CLI for IR / threat-hunting that re-keys CloudTrail by source and scores the
combined chain.

Motivated by Elastic Security Labs' November 2026 write-up of an AWS intrusion
that used **8 identities across 4 accounts**, raised **78 alerts (all medium/low)**,
and only made sense once correlated by source IP — including a return after a
**14-day gap** that fixed correlation windows cannot span. See
[Elastic Security Labs](https://www.elastic.co/security-labs) and the
[Wiz Qubole write-up](https://www.wiz.io/blog) for the trusted-vendor variant.

## What it does

Groups CloudTrail events by source IP (AWS-service sources and allowlisted
ranges excluded) and runs six source-keyed checks over a **sliding** window:

| Check | What it flags |
|-------|---------------|
| **SP-001** | One source used many distinct principals (default ≥3) or ≥2 accounts within the window — the core cross-identity pivot |
| **SP-002** | An EC2 instance-role session (`i-…`) used from a non-AWS IP |
| **SP-003** | Recon fingerprint — `GetCallerIdentity` / `GetSessionToken` |
| **SP-004** | A burst of secret/credential reads (`GetSecretValue`, `GetParameter --with-decryption`, `DescribeInstanceAttribute userData`) from one source |
| **SP-005** | Secret/credential **harvest → execute** (`ssm:SendCommand` / `lambda:UpdateFunctionCode`) within minutes |
| **SP-006** | A source that went dormant ≥7 days then returned — the long-window link |

Each source gets a weighted score and a ranked **incident timeline** (text, JSON,
or Markdown) listing every identity, account, API call, and `eventID`.

## Install

```bash
pip install source-pivot        # from PyPI (once published)
# or from source:
pip install -e .
```

Python 3.10+. No runtime dependencies.

## Usage

```bash
# A local directory of CloudTrail .json / .json.gz (e.g. an org trail export)
source-pivot ./cloudtrail-logs/

# Markdown incident timeline to a file
source-pivot ./cloudtrail-logs/ --format markdown -o incident.md

# Stream from stdin (e.g. piped from aws s3 cp ... -)
cat trail.json | source-pivot --stdin --format json

# Pivot on a published IOC list (full timelines for just those sources)
source-pivot ./cloudtrail-logs/ --ioc known-bad-ips.txt

# Exclude your scanners / CI egress
source-pivot ./cloudtrail-logs/ --allowlist allowlist.txt
```

Useful knobs: `--window-days` (default 30), `--min-principals`, `--min-accounts`,
`--burst-threshold`, `--harvest-exec-window`, `--dormancy-days`, `--min-score`.

**Exit code:** `1` when any source scored (so cron/CI can alert), `0` otherwise,
`2` on usage error.

### Input

CloudTrail delivery format (`{"Records": [ ... ]}`), JSON arrays, single records,
or JSON-lines — plain or `.gz`. Unparseable records are skipped. Ingestion is
local-file / stdin today; S3 and CloudTrail Lake / Athena are on the roadmap.

## How to validate it on real data

- **flaws.cloud / flaws2 public CloudTrail dataset** (Summit Route): label the
  known attacker source(s); they should rank at the top.
- **Stratus Red Team** (Datadog) in a sandbox account: run
  `ec2-get-user-data`, `secretsmanager-batch-retrieve-secrets`, and
  `ssm-send-command` from one IP with several principals and confirm
  SP-001/004/005 fire.
- The repo's own test suite replays an Elastic-shaped intrusion (8 identities,
  4 accounts, 14-day gap) and asserts a 30-day window links it into one source
  while a fixed 1-day window misses the pivot.

## Authorized use only

`source-pivot` is a **defensive** analysis tool for CloudTrail logs **you are
authorized to review** — your own accounts, or an engagement with written
permission. It reads log files; it never calls AWS APIs and never touches a live
account. Use it only where you have authorization. The authors accept no
liability for misuse.

## License

MIT — see [LICENSE](LICENSE).
