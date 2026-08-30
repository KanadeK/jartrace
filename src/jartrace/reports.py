"""Value-redacted report projections for JarTrace results."""

from __future__ import annotations

import html
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

from jartrace.model import Decision, EventActual, EventResult, TraceResult

REPORT_FILENAMES = (
    "jartrace-report.json",
    "jartrace-report.md",
    "jartrace-report.html",
)


class ReportError(OSError):
    """Raised when a report directory cannot be created safely."""


def _timestamp(event: EventResult) -> str:
    return event.at.isoformat().replace("+00:00", "Z")


def _json_actual(value: EventActual | None) -> str | list[str] | None:
    return list(value) if isinstance(value, tuple) else value


def _decision_data(decision: Decision) -> dict[str, str | None]:
    return {
        "cookie_name": decision.cookie_name,
        "outcome": decision.outcome,
        "rule_id": decision.rule_id,
        "reason": decision.reason,
        "domain": decision.domain,
        "path": decision.path,
    }


def _event_data(event: EventResult) -> dict[str, Any]:
    return {
        "id": event.id,
        "at": _timestamp(event),
        "type": event.type,
        "expected": _json_actual(event.expected),
        "actual": _json_actual(event.actual),
        "matched": event.matched,
        "decisions": [_decision_data(decision) for decision in event.decisions],
        "notes": list(event.notes),
    }


def _report_data(result: TraceResult) -> dict[str, Any]:
    return {
        "schema_version": result.schema_version,
        "scenario": result.scenario_name,
        "passed": result.passed,
        "mismatch_count": result.mismatch_count,
        "notes": list(result.notes),
        "events": [_event_data(event) for event in result.events],
    }


def _status(event: EventResult) -> str:
    if event.matched is False:
        return "MISMATCH"
    if event.matched is True:
        return "OK"
    return "UNCHECKED"


def _actual(event: EventResult) -> str:
    if isinstance(event.actual, tuple):
        return f"sent=[{', '.join(event.actual)}]"
    return f"actual={event.actual}"


def _single_line(value: str) -> str:
    return "".join(character if character.isprintable() else "?" for character in value)


def _markdown(value: str) -> str:
    return html.escape(_single_line(value), quote=False).replace("|", "\\|")


def terminal_report(result: TraceResult) -> str:
    """Render the concise terminal timeline."""

    label = "PASS" if result.passed else "FAIL"
    noun = "mismatch" if result.mismatch_count == 1 else "mismatches"
    lines = [
        f"{label} {_single_line(result.scenario_name)} — {result.mismatch_count} expectation {noun}"
    ]
    for event in result.events:
        lines.append(f"{_single_line(event.id)} {event.type} {_status(event)} {_actual(event)}")
        for decision in event.decisions:
            lines.append(
                f"  {decision.rule_id} {decision.outcome} "
                f"{_single_line(decision.cookie_name)}: {_single_line(decision.reason)}"
            )
    for note in result.notes:
        lines.append(f"NOTE {_single_line(note)}")
    return "\n".join(lines) + "\n"


def json_report(result: TraceResult) -> str:
    """Render stable UTF-8 JSON."""

    return json.dumps(_report_data(result), ensure_ascii=False, indent=2) + "\n"


def markdown_report(result: TraceResult) -> str:
    """Render a portable Markdown timeline."""

    label = "PASS" if result.passed else "FAIL"
    lines = [
        f"# JarTrace report: {_markdown(result.scenario_name)}",
        "",
        f"**Result:** {label} — {result.mismatch_count} expectation mismatch(es)",
        "",
        "| Event | Type | Status | Actual |",
        "| --- | --- | --- | --- |",
    ]
    for event in result.events:
        lines.append(
            f"| {_markdown(event.id)} | {event.type} | {_status(event)} | "
            f"{_markdown(_actual(event))} |"
        )
    lines.extend(["", "## Decisions", ""])
    for event in result.events:
        for decision in event.decisions:
            lines.append(
                f"- **{_markdown(event.id)}:** `{decision.rule_id}` "
                f"{decision.outcome} "
                f"<code>{html.escape(_single_line(decision.cookie_name))}</code> — "
                f"{_markdown(decision.reason)}"
            )
    if result.notes:
        lines.extend(["", "## Scope notes", ""])
        lines.extend(f"- {_markdown(note)}" for note in result.notes)
    return "\n".join(lines) + "\n"


def html_report(result: TraceResult) -> str:
    """Render a self-contained, script-free HTML report."""

    label = "PASS" if result.passed else "FAIL"
    csp = html.escape("default-src 'none'; style-src 'unsafe-inline'", quote=True)
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(_single_line(event.id))}</td>"
        f"<td>{event.type}</td>"
        f"<td>{_status(event)}</td>"
        f"<td>{html.escape(_actual(event))}</td>"
        "</tr>"
        for event in result.events
    )
    decisions = "".join(
        "<li>"
        f"<strong>{html.escape(_single_line(event.id))}</strong>: "
        f"<code>{decision.rule_id}</code> {decision.outcome} "
        f"<code>{html.escape(_single_line(decision.cookie_name))}</code> — "
        f"{html.escape(_single_line(decision.reason))}"
        "</li>"
        for event in result.events
        for decision in event.decisions
    )
    notes = "".join(f"<li>{html.escape(_single_line(note))}</li>" for note in result.notes)
    notes_section = f"<h2>Scope notes</h2><ul>{notes}</ul>" if notes else ""
    title = html.escape(_single_line(result.scenario_name))
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>JarTrace report: {title}</title>"
        "<style>body{font:16px system-ui;max-width:72rem;margin:2rem auto;padding:0 1rem}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid #bbb;"
        "padding:.5rem;text-align:left}code{font-family:ui-monospace,monospace}</style>"
        "</head><body>"
        f"<h1>JarTrace report: {title}</h1>"
        f"<p><strong>{label}</strong> — {result.mismatch_count} expectation mismatch(es)</p>"
        "<table><thead><tr><th>Event</th><th>Type</th><th>Status</th>"
        f"<th>Actual</th></tr></thead><tbody>{rows}</tbody></table>"
        f"<h2>Decisions</h2><ul>{decisions}</ul>{notes_section}"
        "</body></html>\n"
    )


def report_files(result: TraceResult) -> dict[str, str]:
    """Render the complete report bundle before touching the filesystem."""

    return {
        "jartrace-report.json": json_report(result),
        "jartrace-report.md": markdown_report(result),
        "jartrace-report.html": html_report(result),
    }


def write_report_directory(result: TraceResult, output: Path) -> None:
    """Atomically publish a new report directory without overwriting data."""

    if output.exists():
        raise ReportError("output already exists")
    rendered = report_files(result)
    temporary: Path | None = None
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        temporary = Path(tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent))
        for filename in REPORT_FILENAMES:
            (temporary / filename).write_text(rendered[filename], encoding="utf-8")
        temporary.replace(output)
    except OSError as exc:
        if temporary is not None and temporary.exists():
            shutil.rmtree(temporary)
        raise ReportError(f"unable to write report directory: {exc.__class__.__name__}") from exc
