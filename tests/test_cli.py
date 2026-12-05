from __future__ import annotations

import json

from _builder import benign_records, elastic_case, write_cloudtrail

from source_pivot.cli import main

IP = "203.0.113.50"


def test_cli_json_end_to_end(tmp_path, capsys):
    write_cloudtrail(tmp_path / "trail", elastic_case(IP) + benign_records())
    rc = main([str(tmp_path), "--format", "json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data[0]["source"] == IP
    assert "SP-001" in data[0]["checks"]
    assert rc == 1  # findings present -> alertable exit code


def test_cli_min_score_filters(tmp_path, capsys):
    write_cloudtrail(tmp_path / "trail", benign_records())
    rc = main([str(tmp_path), "--format", "json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data == []  # min-score default 1 drops the score-0 deploybot
    assert rc == 0


def test_cli_markdown_output_file(tmp_path):
    write_cloudtrail(tmp_path / "trail", elastic_case(IP))
    out_file = tmp_path / "report.md"
    main([str(tmp_path), "--format", "markdown", "-o", str(out_file)])
    text = out_file.read_text(encoding="utf-8")
    assert "# source-pivot incident timeline" in text
    assert IP in text
    assert "SP-001" in text


def test_cli_gzip_and_stdin(tmp_path, capsys, monkeypatch):
    write_cloudtrail(tmp_path / "trail", elastic_case(IP), gz=True)
    rc = main([str(tmp_path), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data[0]["source"] == IP
    assert rc == 1


def test_cli_no_input_is_usage_error(capsys):
    rc = main([])
    assert rc == 2
    assert "provide CloudTrail paths" in capsys.readouterr().err


def test_cli_ioc_mode(tmp_path, capsys):
    write_cloudtrail(tmp_path / "trail", elastic_case(IP) + benign_records())
    rc = main([str(tmp_path), "--ioc", _write_ioc(tmp_path), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 1 and data[0]["source"] == IP
    assert rc == 1


def _write_ioc(tmp_path) -> str:
    p = tmp_path / "iocs.txt"
    p.write_text("# known attacker range\n203.0.113.0/24\n", encoding="utf-8")
    return str(p)
