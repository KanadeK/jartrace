# Contributing to JarTrace

JarTrace favors small, evidence-backed changes that keep one parser, one engine,
and one value-free observation model.

## Before coding

1. Describe the concrete Cookie story and the expected stable decision.
2. Confirm it belongs to the documented v0.1 scope; browser profiles, network
   captures, Public Suffix List dependencies, and vendor policy need an explicit
   architecture decision first.
3. Add a focused failing test before changing behavior.

Never include real Cookie values, authentication headers, browser profiles, or
production captures. Use conspicuously synthetic tokens.

## Local workflow

```console
uv sync --locked --extra dev
uv run --locked pytest tests/test_engine.py -q
uv run --locked python scripts/check.py
```

The full gate is required before a pull request. It runs Ruff, strict mypy,
branch coverage, dependency audit, package inspection, an isolated wheel install,
and both example exit paths. Do not weaken a threshold or skip a case to make the
gate pass.

Update `docs/rules.md` when a stable rule changes, the specification for contract
changes, and the changelog for user-visible behavior. Keep commits scoped and do
not add compatibility/fallback paths without a real migration requirement.
