# Research and differentiation

Research date: 2026-08-30.

## Evidence of the problem

Cookie failures are sequence and context problems, not merely parsing problems.
The current HTTP Working Group draft defines separate storage and retrieval
algorithms, including host/domain matching, path matching, secure transport,
HTTP-only access, SameSite context, expiry, and cookie-name prefixes:

- https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html
- https://www.rfc-editor.org/info/rfc6265/

Public issue reports show that these interactions reach application developers:

- Next.js issue 56632 documents deletion of a `__Secure-` cookie being rejected
  when the deleting header omitted the prefix-required attributes:
  https://github.com/vercel/next.js/issues/56632
- MSW issue 2181 documents a cookie present in storage but missing from requests
  because request-path matching was applied incorrectly:
  https://github.com/mswjs/msw/issues/2181
- Playwright issue 13647 shows the recurring ambiguity between “stored,” “visible
  for this URL,” and “sent with this request”:
  https://github.com/microsoft/playwright/issues/13647

These sources establish demand for better explanations. They do not prove that a
new open-source project will receive stars; discoverability and adoption remain
product hypotheses.

## Representative adjacent projects

### `set-cookie-parser`

Repository: https://github.com/nfriedly/set-cookie-parser

It parses `Set-Cookie` input into JavaScript objects. It deliberately copies some
attribute values without enforcing a browser storage/retrieval story. JarTrace
uses a sequence of set/request events, records rule decisions, checks expected
behavior, and redacts values from output.

### `cookie`

Repository: https://github.com/jshttp/cookie

It is a server-side parser and serializer. JarTrace is neither middleware nor a
header construction library; it is a scenario runner and CI evidence generator.

### `tough-cookie`

Repository: https://github.com/salesforce/tough-cookie

It is an RFC-oriented Node.js CookieJar intended for applications. JarTrace owns
a narrower teaching/testing workflow: stable reasons for each store and send
decision, declared expectations, deterministic reports, and value redaction.
JarTrace does not position its v0.1 model as a drop-in browser CookieJar.

### Browser and API testing tools

Playwright and browser developer tools expose real runtime Cookie state. They are
the professional acceptance layer when browser fidelity matters. JarTrace runs
offline before that layer and makes a compact intended story reviewable in Git.

## Local-project overlap audit

The local `D:\我的\GitHub` inventory was searched for `SameSite`, `Set-Cookie`,
`cookie jar`, `cookie scope`, and `cookie timeline`. No project owns this
storage/retrieval scenario contract. Two keyword hits are adjacent but distinct:

- `TraceHush` redacts sensitive values from traces; it does not implement Cookie
  storage or retrieval semantics.
- `VaryProof` audits HTTP representation variation; it does not maintain Cookie
  state or explain SameSite/domain/path decisions.

The exact `JarTrace` repository/name searches did not surface a matching public
Cookie project on the research date. Search availability is not proof of global
absence, so the differentiation claim rests on the inspected representative
projects and the explicit product boundary above.

## Why this direction may earn attention

- The failure mode is familiar to web developers and security reviewers.
- A committed scenario can reproduce the problem without a live identity system.
- The result is visually demonstrable in a short terminal trace and HTML report.
- Zero runtime dependencies and synthetic input reduce adoption and privacy cost.
- Stable JSON makes the engine useful beyond the bundled presentation formats.

These are opportunity signals, not a forecast or guarantee of stars.

