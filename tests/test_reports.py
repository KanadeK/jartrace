from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from jartrace.engine import run_scenario
from jartrace.model import RequestEvent, Scenario, SetEvent, TraceResult
from jartrace.reports import html_report, json_report, markdown_report, terminal_report

NOW = datetime(2026, 1, 1, tzinfo=UTC)
SECRET = "synthetic-secret-must-not-leak"


def mismatched_trace() -> TraceResult:
    return run_scenario(
        Scenario(
            schema_version=1,
            name="redirect <script>alert(1)</script>",
            events=(
                SetEvent(
                    id="set-session",
                    at=NOW,
                    url="https://app.example.test/login",
                    set_cookie=f"sid={SECRET}; Path=/; Secure; HttpOnly; SameSite=Lax",
                    source="http",
                    expect="stored",
                ),
                RequestEvent(
                    id="request-<script>",
                    at=NOW + timedelta(seconds=1),
                    url="https://app.example.test/home",
                    method="GET",
                    source="http",
                    same_site_context="same-site",
                    expect_sent=(),
                ),
            ),
        )
    )


def test_json_report_has_stable_machine_readable_shape() -> None:
    data = json.loads(json_report(mismatched_trace()))

    assert data["schema_version"] == 1
    assert data["scenario"] == "redirect <script>alert(1)</script>"
    assert data["passed"] is False
    assert data["mismatch_count"] == 1
    assert data["events"][1]["at"] == "2026-01-01T00:00:01Z"
    assert data["events"][1]["actual"] == ["sid"]
    assert data["events"][1]["matched"] is False
    assert data["events"][1]["decisions"][0]["rule_id"] == "JT200"


def test_all_reports_are_value_redacted() -> None:
    trace = mismatched_trace()
    reports = (
        terminal_report(trace),
        json_report(trace),
        markdown_report(trace),
        html_report(trace),
    )

    assert all(SECRET not in report for report in reports)
    assert all(r"C:\private\scenario.json" not in report for report in reports)


def test_terminal_and_markdown_show_timeline_and_mismatch() -> None:
    trace = mismatched_trace()

    terminal = terminal_report(trace)
    markdown = markdown_report(trace)

    assert "FAIL redirect <script>alert(1)</script> — 1 expectation mismatch" in terminal
    assert "request-<script> request MISMATCH sent=[sid]" in terminal
    assert "# JarTrace report: redirect &lt;script&gt;alert(1)&lt;/script&gt;" in markdown
    assert "| request-&lt;script&gt; | request | MISMATCH | sent=[sid] |" in markdown
    assert "`JT200`" in markdown


def test_html_report_is_script_free_and_escapes_untrusted_text() -> None:
    report = html_report(mismatched_trace())

    assert "<script" not in report.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report
    assert "request-&lt;script&gt;" in report
    assert "default-src &#x27;none&#x27;" in report
