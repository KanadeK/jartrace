from __future__ import annotations

from pathlib import Path

from jartrace.engine import run_scenario
from jartrace.reports import html_report, json_report, markdown_report, terminal_report
from jartrace.scenario import load_scenario

ROOT = Path(__file__).resolve().parents[1]


def test_passing_example_exercises_storage_retrieval_and_scope_note() -> None:
    result = run_scenario(load_scenario(ROOT / "examples" / "redirect-login.json"))

    assert result.passed is True
    assert result.mismatch_count == 0
    assert {event.actual for event in result.events if isinstance(event.actual, str)} >= {
        "stored",
        "replaced",
        "deleted",
    }
    assert "JT090 Domain cookie not checked against the Public Suffix List" in result.notes


def test_mismatch_example_fails_for_documented_samesite_rule() -> None:
    result = run_scenario(load_scenario(ROOT / "examples" / "regression-mismatch.json"))

    assert result.passed is False
    assert result.mismatch_count == 1
    assert result.events[-1].actual == ()
    assert result.events[-1].decisions[0].rule_id == "JT207"


def test_example_values_are_absent_from_every_report() -> None:
    for filename in ("redirect-login.json", "regression-mismatch.json"):
        result = run_scenario(load_scenario(ROOT / "examples" / filename))
        reports = (
            terminal_report(result),
            json_report(result),
            markdown_report(result),
            html_report(result),
        )
        assert all("synthetic-" not in report for report in reports)


def test_user_documentation_covers_commands_rules_limits_and_repair() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    rules = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    repair = (ROOT / "docs" / "repair.md").read_text(encoding="utf-8")
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")

    for command in ("jartrace check", "jartrace schema", "jartrace version"):
        assert command in readme
    for rule_id in ("JT001", "JT008", "JT090", "JT100", "JT207"):
        assert rule_id in rules
    assert "does not use the Public Suffix List" in readme
    assert "exits 1" in repair
    assert "Never submit real Cookie values" in security
