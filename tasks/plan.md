# Implementation plan: JarTrace v0.1.0

## Overview

Build the risk-first slice first: parse a tiny scenario, store one protected
Cookie, and explain one request without revealing the value. Expand from that
proven path into the remaining storage/retrieval rules, reports, CLI, packaging,
and release automation.

## Architecture decisions

- Standard-library runtime keeps installation small and avoids delegating the
  reason model to an opaque CookieJar.
- Scenario-provided same-site context is the unique source of truth in v0.1; the
  engine will not guess browser ancestry or registrable domains.
- Reports are projections of one versioned result model, preventing multiple
  truth sources.
- Report output is transactional and refuses existing destinations.

## Dependency graph

```text
schema/model -> Cookie primitives -> event engine -> report projections -> CLI
       \-----------------------------------------------------------> examples
all slices -> release gate -> CI/release workflow -> remote verification
```

## Phase 1: Foundation

- Task 1: package metadata, result model, and strict scenario boundary.
- Task 2: protected host-only Cookie storage and retrieval slice.

Checkpoint: focused tests pass; synthetic values cannot enter result records.

## Phase 2: Cookie behavior

- Task 3: Domain/Path matching, replacement, deletion, and expiry.
- Task 4: SameSite/HttpOnly request contexts and deterministic ordering.

Checkpoint: the redirect example passes and the known regression mismatches.

## Phase 3: Product surface

- Task 5: terminal, JSON, Markdown, and script-free HTML reports.
- Task 6: CLI exit codes and transactional output integration.
- Task 7: examples, user documentation, rule catalog, and repair guide.

Checkpoint: end-to-end commands exercise both success and failure paths.

## Phase 4: Release

- Task 8: complete check script, CI, packaging, security/audit checks.
- Task 9: five-axis code review and blocking-finding repair.
- Task 10: GitHub repository, tag, Release assets, public install verification,
  contributor audit, and Gmail notification.

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Browser divergence from the draft | High | Explicit scope, reason IDs, browser-authority limitation |
| Secret leakage in reports | High | Result model excludes values; exhaustive redaction tests |
| Partial report output | Medium | Write temporary sibling, rename only after all formats succeed |
| Parser accepts ambiguous input | Medium | Strict keys/types/limits; no silent defaults except specified Cookie defaults |
| Package works only from checkout | Medium | Isolated wheel install and console/module smoke tests |
| GitHub authentication or CI failure | Medium | Use official auth recovery, inspect exact remote state, iterate from CI evidence |

## Open questions

None block v0.1. Future conformance and PSL work remain explicitly outside scope.

