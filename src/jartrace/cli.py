"""JarTrace command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from jartrace import __version__
from jartrace.engine import run_scenario
from jartrace.reports import ReportError, terminal_report, write_report_directory
from jartrace.scenario import SCENARIO_SCHEMA, ScenarioError, load_scenario


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jartrace",
        description="Explain synthetic HTTP Cookie storage and retrieval stories.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="run and explain a JSON scenario")
    check.add_argument("scenario", type=Path, help="path to the scenario JSON")
    check.add_argument(
        "--output",
        type=Path,
        help="new directory for JSON, Markdown, and HTML reports",
    )
    commands.add_parser("schema", help="print the scenario JSON Schema")
    commands.add_parser("version", help="print the installed version")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run JarTrace and return its documented process exit code."""

    arguments = _parser().parse_args(argv)
    if arguments.command == "version":
        print(f"jartrace {__version__}")
        return 0
    if arguments.command == "schema":
        print(json.dumps(SCENARIO_SCHEMA, ensure_ascii=False, indent=2))
        return 0

    try:
        result = run_scenario(load_scenario(arguments.scenario))
        if arguments.output is not None:
            write_report_directory(result, arguments.output)
    except (ReportError, ScenarioError) as exc:
        message = "".join(character if character.isprintable() else "?" for character in str(exc))
        print(f"jartrace: error: {message}", file=sys.stderr)
        return 2
    print(terminal_report(result), end="")
    return 0 if result.passed else 1
