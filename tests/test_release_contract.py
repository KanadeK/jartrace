from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_ci_covers_supported_boundaries_on_linux_and_windows() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    assert "ubuntu-latest" in workflow
    assert "windows-latest" in workflow
    assert '"3.11"' in workflow
    assert '"3.14"' in workflow
    assert "uv run --locked --extra dev python scripts/check.py" in workflow
    assert "permissions:\n  contents: read" in workflow


def test_release_workflow_runs_gate_and_names_exact_assets() -> None:
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    assert "uv run --locked --extra dev python scripts/check.py --artifacts-dir dist" in workflow
    for filename in (
        "jartrace-0.1.0-py3-none-any.whl",
        "jartrace-0.1.0.tar.gz",
        "jartrace-0.1.0-demo.zip",
    ):
        assert f"dist/{filename}" in workflow
    assert "gh release create" in workflow
    assert "softprops" not in workflow


def test_release_documents_have_versioned_user_facing_content() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    notes = (ROOT / "RELEASE_NOTES.md").read_text(encoding="utf-8")
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")

    assert "## [0.1.0] - 2026-08-30" in changelog
    assert "Value-free Cookie decision timelines" in notes
    assert "uv run --locked python scripts/check.py" in contributing
