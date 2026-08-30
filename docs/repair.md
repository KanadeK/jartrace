# Command-specific repair guide

JarTrace fails fast; it does not guess around invalid input or overwrite evidence.

## `jartrace check` exits 2

Read the single `jartrace: error:` line. It intentionally omits the absolute input
path and any captured header.

- For invalid JSON or an unknown/missing field, run `jartrace schema` and compare
  the named field with the exported schema.
- Timestamps must be UTC and end in `Z`; events must already be chronological and
  IDs unique.
- URLs must use `http` or `https`, include a host, and contain no credentials.
- If the error is `output already exists`, choose a new `--output` directory or
  deliberately move/remove the prior report yourself. JarTrace never overwrites
  it.

After changing only the reported issue, rerun the same command. Exit `2` means no
final report directory was published.

## `jartrace check` exits 1

The scenario ran successfully; at least one declared expectation differs. Find
the `MISMATCH` event in terminal output, then read its `JT...` decision in the
JSON or Markdown report.

- If the observed rule is the behavior you intended, update the fixture's
  `expect` or ordered `expect_sent` list.
- If the fixture records a required product behavior, keep the fixture unchanged
  and repair the application configuration that produced the original story.
- Do not change Cookie values to repair an assertion: values are deliberately
  outside JarTrace observations.

The included `examples/regression-mismatch.json` intentionally exits `1` with
`JT207` so CI integrations can prove they preserve the mismatch contract.

## Locked development command fails

Run `uv sync --locked --extra dev` from the repository root, then rerun
`uv run --locked python scripts/check.py`. If `uv` says the lock is stale, do not
bypass `--locked`; inspect the intended `pyproject.toml` dependency change and
regenerate `uv.lock` as its own reviewed change.

## A report does not resemble a browser result

Check the scope notes first. JarTrace does not resolve the Public Suffix List,
derive same-site retrieval context from a document tree, model cross-site
SameSite creation checks, or emulate vendor policy. Reduce the discrepancy to a
synthetic scenario; if it depends on one of those omitted policies, use a real
browser test as the authority and keep the limitation explicit.
