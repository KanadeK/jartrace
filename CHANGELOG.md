# Changelog

All notable user-facing changes are recorded here. JarTrace follows semantic
versioning after the initial `0.1.0` release.

## [0.1.0] - 2026-08-30

### Added

- Versioned synthetic Cookie scenario format with strict size, URL, ordering,
  and event validation.
- Deterministic storage, replacement, deletion, expiry, Domain/Path, Secure,
  HttpOnly, SameSite, and name-prefix decisions with stable `JT...` rule IDs.
- Ordered request expectations and deliberate mismatch exit code `1` for CI.
- Value-free terminal, JSON, Markdown, and script-free HTML reports.
- Transactional report directories that refuse to overwrite existing data.
- Passing and intentionally mismatched runnable examples.
- Locked release gate, Linux/Windows CI, wheel/sdist packaging, demo bundle, and
  isolated-install verification.

[0.1.0]: https://github.com/KanadeK/jartrace/releases/tag/v0.1.0
