# Security policy

## Supported versions

Security fixes are applied to the latest `0.1.x` release until a newer minor
series replaces it.

## Reporting a vulnerability

Use the repository's
[private security advisory form](https://github.com/KanadeK/jartrace/security/advisories/new).
Include the smallest synthetic scenario and the affected JarTrace version.
Never submit real Cookie values, browser profiles, authentication headers, or
production captures. If a value is required to demonstrate a parser boundary,
replace it with an unmistakably synthetic token first.

Please do not open a public issue for a suspected value disclosure, filesystem
overwrite, HTML injection, or terminal-control vulnerability.

## Trust boundary

JarTrace treats scenario bytes and strings as untrusted. The main protected assets
are user files, terminal/report integrity, and secret-like Cookie values.

- Input is capped at 2 MiB, 10,000 events, 100,000 potential Cookie evaluations,
  16 KiB per Set-Cookie line, and bounded string fields.
- Only credential-free HTTP(S) URLs are accepted; JarTrace never connects to
  them.
- Reports receive an observation model with no Cookie value field.
- HTML is escaped, script-free, and carries a restrictive content security
  policy; terminal control characters become visible placeholders.
- A report bundle is rendered first, written to a temporary sibling, and renamed
  only when complete. Existing destinations are rejected.

JarTrace does not make unsafe production captures safe. Keep all committed and
shared scenarios synthetic.
