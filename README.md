# JarTrace

[![CI](https://github.com/KanadeK/jartrace/actions/workflows/ci.yml/badge.svg)](https://github.com/KanadeK/jartrace/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/KanadeK/jartrace)](https://github.com/KanadeK/jartrace/releases)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

JarTrace turns a synthetic sequence of `Set-Cookie` responses and HTTP requests
into an executable, reason-coded timeline. It answers the awkward questions that
usually require browser archaeology: Was this Cookie stored, replaced, deleted,
or rejected? Why was it sent—or blocked—on the next request? Did the observed
story still match the expectation in CI?

JarTrace is offline, has no runtime dependencies, never contacts the URLs in a
scenario, and excludes Cookie values from every report.

```text
PASS redirect login — 0 expectation mismatches
set-session set OK actual=stored
  JT100 stored sid: Cookie accepted into the store
cross-site-api request OK sent=[theme]
  JT207 blocked sid: SameSite=Lax blocks this cross-site request context
  JT200 sent theme: Cookie is eligible for this retrieval
```

## Why JarTrace

Cookie libraries parse or serialize headers; browsers expose final state; test
runners tell you an assertion failed. JarTrace focuses on the missing evidence
between those points: a deterministic transition log with stable rule IDs and
optional expectations. Its input is deliberately synthetic so a failing story
can be committed, reviewed, and rerun without capturing credentials.

Useful cases include:

- debugging redirect/login regressions before opening a browser;
- reviewing Domain, Path, Secure, HttpOnly, SameSite, expiry, and prefix rules;
- encoding a production failure as a value-free regression fixture;
- attaching inert JSON, Markdown, or HTML evidence to CI.

## Quick start

JarTrace v0.1.0 is distributed through GitHub Releases rather than PyPI. From a
clone, install the locked development environment and run the passing example:

```console
git clone https://github.com/KanadeK/jartrace.git
cd jartrace
uv sync --locked --extra dev
uv run --locked jartrace check examples/redirect-login.json --output reports/demo
```

The output directory is new and contains `jartrace-report.json`,
`jartrace-report.md`, and `jartrace-report.html`. JarTrace refuses to overwrite an
existing file or directory.

Run the intentionally failing regression fixture:

```console
uv run --locked jartrace check examples/regression-mismatch.json
```

That command exits `1` because the fixture expects a Lax Cookie on a cross-site
POST. The timeline identifies `JT207` as the mismatch cause.

After downloading the wheel from a Release, a standalone environment needs no
third-party runtime packages:

```console
python -m venv .venv
.venv/Scripts/python -m pip install jartrace-0.1.0-py3-none-any.whl
.venv/Scripts/jartrace version
```

On POSIX systems, use `.venv/bin/python` and `.venv/bin/jartrace`.

## Scenario format

A scenario is versioned JSON with chronologically ordered events:

```json
{
  "schema_version": 1,
  "name": "cross-site save",
  "events": [
    {
      "id": "set-csrf",
      "at": "2026-01-01T00:00:00Z",
      "type": "set",
      "url": "https://app.example.test/login",
      "set_cookie": "csrf=synthetic-token; Path=/; Secure; SameSite=Lax",
      "source": "http",
      "expect": "stored"
    },
    {
      "id": "save",
      "at": "2026-01-01T00:00:01Z",
      "type": "request",
      "url": "https://app.example.test/api/save",
      "method": "POST",
      "source": "http",
      "same_site_context": "cross-site-subresource",
      "expect_sent": []
    }
  ]
}
```

Export the machine-readable input schema or check the installed version:

```console
jartrace schema
jartrace version
```

`expect` may be `stored`, `replaced`, `deleted`, or `rejected`.
`expect_sent` is the ordered list of Cookie names. It may repeat a name when
different Domain/Path records with that name are eligible.

Process exit codes form the CI contract:

| Code | Meaning |
| ---: | --- |
| `0` | The scenario is valid and every declared expectation matches. |
| `1` | The scenario ran, but one or more expectations differ. |
| `2` | Input, schema, parsing, or output failed; no partial final report is published. |

## Supported rules and limits

JarTrace implements host-only and Domain cookies, default and explicit Path,
Secure, HttpOnly, SameSite Strict/Lax/None/Default-as-Lax, Max-Age and Expires,
replacement/deletion, expiry, request ordering, and the `__Secure-`/`__Host-`
prefixes. Every decision uses a stable ID documented in
[docs/rules.md](docs/rules.md).

JarTrace is a scoped explainer, not a browser emulator. In v0.1 it:

- does not use the Public Suffix List and emits `JT090` for Domain cookies;
- accepts the caller's same-site context instead of reconstructing frames or
  redirect chains;
- models SameSite retrieval, but not the context-dependent acceptance of
  SameSite Cookies from cross-site responses;
- does not model partitioned cookies, browser-specific policy, storage quotas,
  or clock skew;
- never reads browser profiles, captures traffic, or sends network requests.

The current HTTP Working Group Cookie draft is the behavioral reference. Real
browser acceptance remains authoritative where the documented scope ends.

## Security model

Scenario files are untrusted. JarTrace caps input size and event/header lengths,
accepts only credential-free HTTP(S) URLs, escapes HTML, makes HTML reports
script-free with a restrictive content policy, sanitizes terminal control
characters, and publishes report directories only after every format is ready.

Cookie values exist only in the private in-memory store. The observation model
has no value field, so terminal, JSON, Markdown, and HTML projections cannot
serialize them accidentally. Still, use synthetic values in every scenario.
See [SECURITY.md](SECURITY.md) for reporting guidance and
[docs/architecture.md](docs/architecture.md) for the trust boundary.

## Development and release gate

```console
uv sync --locked --extra dev
uv run --locked python scripts/check.py
```

The single gate runs formatting, lint, strict typing, tests with branch coverage,
dependency audit, package build/metadata inspection, isolated wheel install, and
both example exit paths. No test is skipped to obtain a release.

Project decisions and evidence:

- [Specification](SPEC.md)
- [Architecture](docs/architecture.md)
- [Rule catalog](docs/rules.md)
- [Repair guide](docs/repair.md)
- [Research and differentiation](docs/research.md)
- [Implementation checklist](tasks/todo.md)

## License

MIT. See [LICENSE](LICENSE).
