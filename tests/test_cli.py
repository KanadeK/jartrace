from __future__ import annotations

import json
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

import jartrace.reports
from jartrace.cli import main
from jartrace.engine import run_scenario
from jartrace.reports import write_report_directory
from jartrace.scenario import load_scenario

SECRET = "synthetic-secret-must-not-leak"


def write_scenario(path: Path, *, expected: list[str] | None = None) -> Path:
    data = {
        "schema_version": 1,
        "name": "login redirect",
        "events": [
            {
                "id": "set",
                "at": "2026-01-01T00:00:00Z",
                "type": "set",
                "url": "https://app.example.test/login",
                "set_cookie": f"__Host-session={SECRET}; Path=/; Secure; HttpOnly; SameSite=Lax",
                "source": "http",
                "expect": "stored",
            },
            {
                "id": "request",
                "at": "2026-01-01T00:00:01Z",
                "type": "request",
                "url": "https://app.example.test/home",
                "method": "GET",
                "source": "http",
                "same_site_context": "same-site",
                "expect_sent": ["__Host-session"] if expected is None else expected,
            },
        ],
    }
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_check_returns_zero_and_prints_redacted_timeline(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = write_scenario(tmp_path / "scenario.json")

    exit_code = main(["check", str(path)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "PASS login redirect" in captured.out
    assert SECRET not in captured.out
    assert str(path.resolve()) not in captured.out
    assert captured.err == ""


def test_check_returns_one_for_expectation_mismatch(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = write_scenario(tmp_path / "scenario.json", expected=[])

    exit_code = main(["check", str(path)])

    assert exit_code == 1
    assert "FAIL login redirect" in capsys.readouterr().out


def test_check_returns_two_for_invalid_input_without_path_leak(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "invalid.json"
    path.write_text("not json", encoding="utf-8")

    exit_code = main(["check", str(path)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert "jartrace: error: invalid JSON" in captured.err
    assert str(path.resolve()) not in captured.err


def test_invalid_input_cannot_inject_terminal_control_characters(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "invalid-key.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "name": "malicious key",
                "events": [],
                "bad\nkey": True,
            }
        ),
        encoding="utf-8",
    )

    assert main(["check", str(path)]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.count("\n") == 1
    assert "bad?key" in captured.err


def test_check_writes_all_reports_transactionally(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = write_scenario(tmp_path / "scenario.json")
    output = tmp_path / "nested" / "report"

    exit_code = main(["check", str(path), "--output", str(output)])

    assert exit_code == 0
    assert {item.name for item in output.iterdir()} == {
        "jartrace-report.html",
        "jartrace-report.json",
        "jartrace-report.md",
    }
    for report_path in output.iterdir():
        content = report_path.read_text(encoding="utf-8")
        assert SECRET not in content
        assert str(path.resolve()) not in content
    assert "PASS login redirect" in capsys.readouterr().out


def test_existing_output_is_never_overwritten(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = write_scenario(tmp_path / "scenario.json")
    output = tmp_path / "report"
    output.mkdir()
    sentinel = output / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")

    exit_code = main(["check", str(path), "--output", str(output)])

    assert exit_code == 2
    assert sentinel.read_text(encoding="utf-8") == "keep"
    assert {item.name for item in output.iterdir()} == {"keep.txt"}
    assert "output already exists" in capsys.readouterr().err


def test_format_failure_leaves_no_partial_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_scenario(tmp_path / "scenario.json")
    result = run_scenario(load_scenario(path))
    output = tmp_path / "report"

    def fail_html(_result: object) -> str:
        raise RuntimeError("synthetic formatter failure")

    monkeypatch.setattr(jartrace.reports, "html_report", fail_html)

    with pytest.raises(RuntimeError, match="synthetic formatter failure"):
        write_report_directory(result, output)

    assert output.exists() is False
    assert list(tmp_path.glob(".report.*")) == []


def test_schema_and_version_commands_are_machine_readable(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["schema"]) == 0
    schema = json.loads(capsys.readouterr().out)
    assert schema["title"] == "JarTrace scenario v1"
    assert schema["properties"]["schema_version"]["const"] == 1

    assert main(["version"]) == 0
    assert capsys.readouterr().out == "jartrace 0.1.0\n"


def test_module_entrypoint_runs_real_interpreter() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "jartrace", "version"],
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0
    assert completed.stdout == "jartrace 0.1.0\n"
    assert completed.stderr == ""


def test_module_entrypoint_delegates_to_cli_in_process(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "argv", ["jartrace", "version"])

    with pytest.raises(SystemExit) as raised:
        runpy.run_module("jartrace", run_name="__main__")

    assert raised.value.code == 0
    assert capsys.readouterr().out == "jartrace 0.1.0\n"
