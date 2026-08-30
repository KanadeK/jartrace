"""Run the complete JarTrace build and release acceptance gate."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from collections.abc import Sequence
from pathlib import Path

from jartrace import __version__

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "jartrace"


def _run(
    command: Sequence[str],
    *,
    expected: int = 0,
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(command), flush=True)
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        capture_output=capture,
        text=True,
    )
    if completed.returncode != expected:
        if capture:
            print(completed.stdout, end="")
            print(completed.stderr, end="", file=sys.stderr)
        raise SystemExit(
            f"command exited {completed.returncode}; expected {expected}: {command[0]}"
        )
    return completed


def _artifact_paths(directory: Path) -> tuple[Path, Path, Path]:
    return (
        directory / f"{PACKAGE}-{__version__}-py3-none-any.whl",
        directory / f"{PACKAGE}-{__version__}.tar.gz",
        directory / f"{PACKAGE}-{__version__}-demo.zip",
    )


def _write_demo_bundle(path: Path) -> None:
    members = (
        Path("README.md"),
        Path("LICENSE"),
        Path("examples/redirect-login.json"),
        Path("examples/regression-mismatch.json"),
        Path("docs/rules.md"),
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative in members:
            info = zipfile.ZipInfo(f"jartrace-{__version__}/{relative.as_posix()}")
            info.date_time = (2026, 8, 30, 0, 0, 0)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, (ROOT / relative).read_bytes())


def _validate_distributions(wheel: Path, source: Path, demo: Path) -> None:
    for artifact in (wheel, source, demo):
        if not artifact.is_file() or artifact.stat().st_size == 0:
            raise SystemExit(f"missing release artifact: {artifact.name}")

    with zipfile.ZipFile(wheel) as archive:
        metadata_names = [
            name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
        ]
        if len(metadata_names) != 1:
            raise SystemExit("wheel must contain exactly one METADATA file")
        metadata = archive.read(metadata_names[0]).decode("utf-8")
        if f"Name: {PACKAGE}\n" not in metadata or f"Version: {__version__}\n" not in metadata:
            raise SystemExit("wheel metadata name/version mismatch")
        runtime_requirements = [
            line
            for line in metadata.splitlines()
            if line.startswith("Requires-Dist:") and "extra ==" not in line
        ]
        if runtime_requirements:
            raise SystemExit("wheel unexpectedly declares runtime dependencies")

    with tarfile.open(source, "r:gz") as archive:
        members = set(archive.getnames())
        prefix = f"{PACKAGE}-{__version__}"
        for required in (f"{prefix}/pyproject.toml", f"{prefix}/src/jartrace/cli.py"):
            if required not in members:
                raise SystemExit(f"source distribution is missing {required}")

    with zipfile.ZipFile(demo) as archive:
        names = set(archive.namelist())
        prefix = f"jartrace-{__version__}"
        for required in (
            f"{prefix}/README.md",
            f"{prefix}/examples/redirect-login.json",
            f"{prefix}/examples/regression-mismatch.json",
        ):
            if required not in names:
                raise SystemExit(f"demo bundle is missing {required}")


def _venv_python(directory: Path) -> Path:
    if sys.platform == "win32":
        return directory / "Scripts" / "python.exe"
    return directory / "bin" / "python"


def _smoke_install(wheel: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="jartrace-install-") as temporary:
        environment = Path(temporary) / "venv"
        venv.EnvBuilder(with_pip=True, clear=True).create(environment)
        python = _venv_python(environment)
        _run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-deps",
                str(wheel),
            ]
        )
        version = _run(
            [str(python), "-m", "jartrace", "version"],
            capture=True,
        )
        if version.stdout != f"jartrace {__version__}\n":
            raise SystemExit("installed module reported the wrong version")
        _run(
            [
                str(python),
                "-m",
                "jartrace",
                "check",
                str(ROOT / "examples" / "redirect-login.json"),
            ],
            capture=True,
        )
        mismatch = _run(
            [
                str(python),
                "-m",
                "jartrace",
                "check",
                str(ROOT / "examples" / "regression-mismatch.json"),
            ],
            expected=1,
            capture=True,
        )
        if "JT207" not in mismatch.stdout:
            raise SystemExit("installed mismatch example did not report JT207")


def _build_and_verify(directory: Path) -> None:
    uv = shutil.which("uv")
    if uv is None:
        raise SystemExit("uv is required to build release artifacts")
    directory.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="jartrace-build-constraints-") as temporary:
        constraints = Path(temporary) / "requirements.txt"
        _run(
            [
                uv,
                "export",
                "--locked",
                "--extra",
                "dev",
                "--no-emit-project",
                "--no-sources",
                "--output-file",
                str(constraints),
            ],
            capture=True,
        )
        _run(
            [
                uv,
                "build",
                "--no-sources",
                "--build-constraints",
                str(constraints),
                "--require-hashes",
                "--out-dir",
                str(directory),
            ]
        )
    wheel, source, demo = _artifact_paths(directory)
    _write_demo_bundle(demo)
    _validate_distributions(wheel, source, demo)
    _smoke_install(wheel)
    print("Release artifacts:")
    for artifact in (wheel, source, demo):
        print(f"  {artifact.name} ({artifact.stat().st_size} bytes)")


def _quality_gate() -> None:
    python = sys.executable
    _run([python, "-m", "ruff", "check", "."])
    _run([python, "-m", "ruff", "format", "--check", "."])
    _run([python, "-m", "mypy", "src", "tests", "scripts"])
    with tempfile.TemporaryDirectory(prefix="jartrace-pytest-") as temporary:
        _run(
            [
                python,
                "-m",
                "pytest",
                "-p",
                "no:cacheprovider",
                "--basetemp",
                str(Path(temporary) / "pytest"),
                "--cov=jartrace",
                "--cov-branch",
                "--cov-report=term-missing",
                "--cov-fail-under=90",
            ]
        )
    uv = shutil.which("uv")
    if uv is None:
        raise SystemExit("uv is required to export the locked audit input")
    with tempfile.TemporaryDirectory(prefix="jartrace-audit-") as temporary:
        requirements = Path(temporary) / "requirements.txt"
        _run(
            [
                uv,
                "export",
                "--locked",
                "--extra",
                "dev",
                "--no-emit-project",
                "--output-file",
                str(requirements),
            ],
            capture=True,
        )
        _run(
            [
                python,
                "-m",
                "pip_audit",
                "--requirement",
                str(requirements),
                "--require-hashes",
                "--disable-pip",
                "--strict",
                "--cache-dir",
                str(Path(temporary) / "cache"),
                "--progress-spinner",
                "off",
            ]
        )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        help="new directory that should retain the three release artifacts",
    )
    parser.add_argument("--expected-tag", help="require this v-prefixed tag to match the package")
    arguments = parser.parse_args(argv)

    if arguments.expected_tag is not None and arguments.expected_tag != f"v{__version__}":
        raise SystemExit(
            f"tag {arguments.expected_tag!r} does not match package version v{__version__}"
        )
    _quality_gate()
    if arguments.artifacts_dir is not None:
        artifact_directory = arguments.artifacts_dir.resolve()
        if artifact_directory.exists():
            raise SystemExit("artifacts directory already exists")
        _build_and_verify(artifact_directory)
    else:
        with tempfile.TemporaryDirectory(prefix="jartrace-build-") as temporary:
            _build_and_verify(Path(temporary) / "dist")
    print("JARTRACE_RELEASE_GATE=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
