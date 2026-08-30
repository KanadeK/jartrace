# JarTrace v0.1.0 task checklist

## Task 1: Strict scenario boundary

**Acceptance criteria:**

- [ ] Versioned JSON validates required keys, types, event IDs, timestamps, URLs,
      size limits, and event ordering.
- [ ] Invalid input raises one explicit domain error and creates no output.
- [ ] Result records have no field capable of carrying a Cookie value.

**Verification:** `uv run --locked pytest tests/test_scenario.py -q`

**Dependencies:** None

**Files:** `pyproject.toml`, `src/jartrace/model.py`,
`src/jartrace/scenario.py`, `tests/test_scenario.py`

## Task 2: Protected host-only vertical slice

**Acceptance criteria:**

- [ ] A valid `__Host-` Cookie is stored and sent to an eligible request.
- [ ] Invalid Secure/prefix combinations are rejected with stable rule IDs.
- [ ] Cookie values never appear in an observation.

**Verification:** `uv run --locked pytest tests/test_cookies.py -q -k host`

**Dependencies:** Task 1

**Files:** `src/jartrace/cookies.py`, `src/jartrace/engine.py`,
`tests/test_cookies.py`, `tests/test_engine.py`

## Task 3: Storage lifecycle

**Acceptance criteria:**

- [ ] Domain/Path defaults and matching follow the documented scope.
- [ ] Replacement, deletion, Max-Age precedence, and expiry are deterministic.
- [ ] Unsupported/public-suffix policy is disclosed, not guessed.

**Verification:** `uv run --locked pytest tests/test_cookies.py tests/test_engine.py -q -k 'domain or path or expiry or replace or delete'`

**Dependencies:** Task 2

**Files:** `src/jartrace/cookies.py`, `src/jartrace/engine.py`,
`tests/test_cookies.py`, `tests/test_engine.py`

## Task 4: Retrieval contexts

**Acceptance criteria:**

- [ ] SameSite Strict/Lax/None/Default behavior is reason-coded.
- [ ] HttpOnly blocks non-HTTP retrieval.
- [ ] Sent Cookies are ordered by path length then creation time.

**Verification:** `uv run --locked pytest tests/test_engine.py -q -k 'samesite or httponly or order'`

**Dependencies:** Task 3

**Files:** `src/jartrace/model.py`, `src/jartrace/engine.py`,
`tests/test_engine.py`

## Task 5: Redacted report projections

**Acceptance criteria:**

- [ ] One result produces stable terminal, JSON, Markdown, and HTML.
- [ ] HTML is script-free and escapes untrusted text.
- [ ] Exhaustive tests prove synthetic values and absolute input paths are absent.

**Verification:** `uv run --locked pytest tests/test_reports.py -q`

**Dependencies:** Task 4

**Files:** `src/jartrace/reports.py`, `tests/test_reports.py`

## Task 6: CLI and transactional output

**Acceptance criteria:**

- [ ] Exit 0/1/2 meanings match the spec for console and module entrypoints.
- [ ] Existing output directories are never overwritten.
- [ ] A format failure leaves no partial final output directory.

**Verification:** `uv run --locked pytest tests/test_cli.py -q`

**Dependencies:** Task 5

**Files:** `src/jartrace/cli.py`, `src/jartrace/__main__.py`,
`src/jartrace/__init__.py`, `tests/test_cli.py`

## Task 7: Examples and user documentation

**Acceptance criteria:**

- [ ] Passing and mismatched examples exercise real engine branches.
- [ ] README has quick start, architecture, limitations, acceptance commands,
      and a command-specific repair flow.
- [ ] Rule catalog and security policy match implementation.

**Verification:** run both documented example commands and documentation checks.

**Dependencies:** Task 6

**Files:** `examples/*`, `README.md`, `docs/rules.md`, `docs/repair.md`,
`SECURITY.md`

## Task 8: Release gate and automation

**Acceptance criteria:**

- [ ] Locked lint, format, typing, tests, branch coverage, audit, build, metadata,
      isolated install, and example checks run from one script.
- [ ] GitHub CI runs on Ubuntu and Windows; release workflow uploads exact assets.
- [ ] No quality gate is bypassed to obtain green status.

**Verification:** `uv run --locked python scripts/check.py`

**Dependencies:** Task 7

**Files:** `scripts/check.py`, `.github/workflows/ci.yml`,
`.github/workflows/release.yml`, `uv.lock`, `CHANGELOG.md`

## Task 9: Review and repair

**Acceptance criteria:**

- [ ] Correctness, simplicity, architecture, security, and performance reviewed.
- [ ] Every Critical/Required finding fixed and reverified.
- [ ] Working tree is clean on the intended release commit.

**Verification:** full release gate plus exact staged/committed diff review.

**Dependencies:** Task 8

**Files:** only files required by concrete findings

## Task 10: Public release closure

**Acceptance criteria:**

- [ ] Public `KanadeK/jartrace`, main/tag CI, annotated `v0.1.0`, non-draft Release,
      wheel, sdist, and demo bundle are verified.
- [ ] Fresh public artifact install runs the passing example.
- [ ] Contributor list contains only intended identities and Gmail is sent to self.

**Verification:** GitHub API/CLI evidence, clean install smoke, Gmail send result.

**Dependencies:** Task 9

**Files:** no source changes unless remote evidence reveals a real release defect

