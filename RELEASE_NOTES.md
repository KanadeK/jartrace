# JarTrace v0.1.0

Value-free Cookie decision timelines for debugging and CI.

This first release turns synthetic `Set-Cookie` and request events into a
deterministic explanation of storage and retrieval behavior. Stable rule IDs
cover Domain/Path matching, Secure, HttpOnly, SameSite, expiry, replacement,
deletion, and the `__Secure-`/`__Host-` prefixes.

Highlights:

- exit `0` for matching stories, `1` for expectation regressions, and `2` for
  invalid input/output failures;
- terminal, JSON, Markdown, and inert HTML evidence without Cookie values;
- a passing redirect/login story and a deliberate SameSite mismatch fixture;
- no runtime dependencies and no network access;
- wheel, source distribution, and self-contained demo ZIP, each exercised by the
  release gate before publication.

JarTrace v0.1.0 intentionally does not consult the Public Suffix List or infer a
browser's same-site context. Domain cookies carry a visible `JT090` scope note.
