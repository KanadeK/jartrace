# Specification: JarTrace v0.1.0

## Objective

JarTrace is an offline CLI for web developers, QA engineers, and security
reviewers who need an executable explanation of Cookie behavior. Given a
synthetic, versioned JSON sequence of `Set-Cookie` and request events, it must:

1. maintain a deterministic in-memory cookie store;
2. explain why every set operation was stored, replaced, deleted, or rejected;
3. explain why every stored cookie was sent or blocked for each request;
4. compare actual behavior with optional expectations; and
5. emit value-redacted evidence suitable for local review and CI.

The current HTTP Working Group cookie draft is the behavioral source for the
implemented rules. Where browser policy is intentionally outside scope, the
report must say so rather than infer behavior.

## Assumptions authorized by the request

- Public repository: `KanadeK/jartrace`.
- License: MIT.
- Initial release: `v0.1.0`.
- Implementation: Python 3.11+ CLI with no runtime dependencies.
- Publication channel: GitHub repository and GitHub Release assets; no PyPI
  publication is required for v0.1.0.
- Completion includes remote CI, tag/Release verification, clean artifact install,
  contributor audit, and Gmail notification to the signed-in user.

## Technology stack

- Python 3.11 through 3.14.
- Standard library only at runtime: `argparse`, `dataclasses`, `datetime`,
  `email.utils`, `html`, `json`, `pathlib`, `urllib.parse`.
- `hatchling` build backend declared in `pyproject.toml`.
- Locked development tools: pytest, pytest-cov, Ruff, mypy, build, and pip-audit.
- GitHub Actions on Ubuntu and Windows with supported Python versions.

Packaging follows the Python `pyproject.toml` specification and uv's documented
locked-project/build workflow:

- https://packaging.python.org/en/latest/specifications/pyproject-toml/
- https://docs.astral.sh/uv/concepts/projects/sync/
- https://docs.astral.sh/uv/guides/package/

## Commands

```console
uv lock
uv sync --locked --extra dev
uv run --locked jartrace check examples/redirect-login.json --output reports/demo
uv run --locked pytest tests -q
uv run --locked pytest tests --cov=jartrace --cov-branch --cov-report=term-missing --cov-fail-under=90
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy src tests scripts
uv build --no-sources
uv run --locked python scripts/check.py
```

## User contract

### CLI

```console
jartrace check SCENARIO [--output DIR]
jartrace schema
jartrace version
python -m jartrace ...
```

`check` prints a concise timeline. With `--output`, it writes:

- `jartrace-report.json`
- `jartrace-report.md`
- `jartrace-report.html`

Exit codes:

- `0`: scenario is valid and all declared expectations match;
- `1`: scenario ran, but at least one declared expectation differs;
- `2`: input, schema, parsing, or output failure; no partial output directory.

### Scenario schema

Top-level required keys:

```json
{
  "schema_version": 1,
  "name": "redirect login",
  "events": []
}
```

Every event has a unique `id`, an ISO-8601 UTC `at` timestamp, and `type`.

A set event includes:

```json
{
  "id": "set-session",
  "at": "2026-01-01T00:00:00Z",
  "type": "set",
  "url": "https://app.example.test/login/callback",
  "set_cookie": "__Host-session=synthetic-secret; Path=/; Secure; HttpOnly; SameSite=Lax",
  "source": "http",
  "expect": "stored"
}
```

`source` is `http` or `non-http`. `expect` is `stored`, `replaced`, `deleted`,
or `rejected`.

A request event includes:

```json
{
  "id": "cross-site-post",
  "at": "2026-01-01T00:00:01Z",
  "type": "request",
  "url": "https://app.example.test/api/save",
  "method": "POST",
  "source": "http",
  "same_site_context": "cross-site-subresource",
  "expect_sent": []
}
```

`same_site_context` is one of:

- `same-site`;
- `cross-site-top-level`;
- `cross-site-subresource`.

The scenario supplies this context explicitly so v0.1 does not pretend to own
browser document ancestry, redirect-chain classification, or Public Suffix List
resolution. `cross-site-top-level` only permits Lax cookies for safe HTTP methods.
`expect_sent` preserves order and may repeat a name because different Domain/Path
Cookie records can share that name in one request.

## Supported behavior

- One Cookie per `Set-Cookie` event.
- Case-insensitive attribute names; last recognized attribute wins.
- Cookie name/value pairs are capped at 4096 octets; attribute values over 1024
  octets are ignored.
- Host-only cookies when `Domain` is absent.
- Suffix-boundary Domain matching against the response/request host.
- RFC-style default Path derivation and path matching.
- Secure-only retrieval for `https` URLs.
- HttpOnly exclusion for non-HTTP retrieval.
- SameSite Strict, Lax, None, and Default-as-Lax retrieval.
- `SameSite=None` requires Secure.
- `__Secure-` requires a secure origin and Secure.
- `__Host-` additionally requires no Domain and explicit `Path=/`.
- Cookie name prefix checks are case-insensitive, and insecure origins cannot
  overlay an existing Secure Cookie's name/Domain/Path scope.
- `Max-Age` takes precedence over `Expires`; non-positive Max-Age deletes, and
  future expiry is limited to 400 days.
- Replacement identity is name + domain + host-only flag + path.
- Expired cookies are removed before each event.
- Request Cookie ordering is longer path first, then older creation time.

## Security and resource boundaries

Trust boundary: the scenario file and every string inside it are untrusted.
Assets: filesystem integrity, terminal/report integrity, and secret-like Cookie
values. Abuse cases drive the first tests.

- Reject files larger than 2 MiB, more than 10,000 events, more than 100,000
  potential Cookie evaluations, headers larger than 16 KiB, and unbounded strings.
- Accept only `http` and `https` URLs with a host; never make network requests.
- Never execute scenario content or interpolate it into a shell command.
- Escape every value rendered into HTML.
- Never include Cookie values, absolute input paths, or captured headers in any
  terminal, JSON, Markdown, or HTML report.
- Write all report files to a temporary sibling and atomically rename the
  directory only after every format succeeds.
- Fail if the requested output path already exists; never overwrite user data.

## Project structure

```text
src/jartrace/model.py      immutable domain records and enums
src/jartrace/scenario.py   JSON boundary validation
src/jartrace/cookies.py    header parsing and Cookie matching primitives
src/jartrace/engine.py     ordered store/retrieval event engine
src/jartrace/reports.py    redacted terminal/JSON/Markdown/HTML output
src/jartrace/cli.py        argparse boundary and exit-code contract
tests/                     unit and CLI integration tests
examples/                  passing and intentionally mismatched scenarios
docs/                      research, rules, security, and repair guidance
scripts/check.py           complete local release gate
tasks/                     implementation plan and checklist
```

## Code style

Use typed, immutable records at the model boundary and short pure functions for
matching rules. Do not add framework-style abstractions or silent fallbacks.

```python
def path_matches(request_path: str, cookie_path: str) -> bool:
    if request_path == cookie_path:
        return True
    return request_path.startswith(cookie_path) and (
        cookie_path.endswith("/") or request_path[len(cookie_path)] == "/"
    )
```

## Testing strategy

- Unit tests: parsing, default path, domain/path matching, prefix rules, expiry,
  replacement, SameSite, ordering, and redaction.
- Integration tests: complete passing and mismatched scenarios, output
  transaction behavior, exit codes, module entrypoint, and installed CLI.
- Property-like table tests: boundary combinations without random/flaky input.
- Branch coverage: at least 90%; no skips or weakened assertions.
- Runtime acceptance: a clean wheel install must run both example paths and
  generate the expected reports.

## Boundaries

Always:

- validate at the JSON/CLI boundary and fail fast;
- preserve deterministic ordering and value redaction;
- test expected failure paths as product behavior;
- use exact-path Git staging inside this child repository.

Ask first for future changes:

- reading real browser/network captures;
- adding network access or a hosted service;
- adding Public Suffix List or browser-engine dependencies;
- publishing to a package registry other than GitHub Releases.

Never:

- log or report Cookie values;
- claim browser conformance from the scoped engine;
- overwrite an existing report directory;
- add fallback behavior that turns invalid input into a guessed scenario.

## Success criteria

- All supported rules have focused tests and stable reason IDs.
- The passing example exits 0 and the regression example exits 1 for the
  documented reason.
- No report contains any synthetic Cookie value from the examples or tests.
- Full release gate passes on a clean checkout with at least 90% branch coverage.
- Wheel and source distribution build reproducibly enough for byte-content
  inspection, and the wheel installs/runs in an isolated environment.
- GitHub main/tag CI pass; `v0.1.0` Release exposes wheel, sdist, and demo bundle.
- A fresh download/install smoke test passes and contributors contain only the
  intended account before Gmail is sent.

## Known limitations

JarTrace v0.1.0 does not consult the Public Suffix List and therefore cannot prove
that every `Domain` attribute a browser would reject is rejected. It validates
syntactic/suffix relationship and emits a report note for Domain cookies. Real
browser acceptance remains the final authority.

Set events do not carry document ancestry, request site, or navigation context.
JarTrace therefore models SameSite retrieval but not the context-dependent rules
that can reject creation of Lax, Strict, or Default Cookies in cross-site responses.
