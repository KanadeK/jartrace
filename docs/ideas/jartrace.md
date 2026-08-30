# JarTrace: executable cookie behavior stories

## Problem statement

How might we let web developers and QA engineers prove why a cookie is stored,
rejected, sent, or withheld across a request sequence without capturing a real
browser session or exposing an authentication value?

## Directions considered

1. A GitHub Actions cache-key explainer. Useful, but it overlaps the existing
   local `ci-timebox` workflow-analysis surface and public CI security analyzers.
2. A read-only rebase rehearsal tool. Valuable, but Git already provides the
   merge machinery and current stacked-branch tools increasingly include atomic
   conflict preflights.
3. A configuration-precedence provenance debugger. Broad, but a useful v0.1
   would need several format and framework adapters before proving its wedge.
4. A documentation/error-contract checker. Distinct, but failures are less
   frequent and the first release would be tied to project-specific conventions.
5. An executable Cookie story. Existing tools parse headers, maintain jars, or
   edit browser state; the missing job is a deterministic, redacted explanation
   of the whole storage/retrieval sequence with assertions suitable for CI.

## Recommended direction

Build JarTrace as a zero-runtime-dependency Python CLI. A versioned JSON file
describes synthetic `Set-Cookie` responses and later requests. JarTrace maintains
a deterministic cookie store, evaluates each rule, compares the observed result
with declared expectations, and writes terminal, JSON, Markdown, and inert HTML
evidence. Reports contain cookie names and rule reasons but never cookie values.

The product is not another Cookie editor and not a browser replacement. It is a
small executable specification for one recurring debugging question: “why did
this cookie disappear?”

## Key assumptions to validate

- Developers can express a troublesome redirect/request flow as 3–10 synthetic
  events. Validation: the committed SSO-style example must be readable without
  knowing JarTrace internals.
- Reason-coded per-cookie decisions are more useful than a final Cookie header.
  Validation: every stored or blocked decision must carry a stable rule ID and
  source event.
- Redacting values by design still leaves enough evidence to debug scope rules.
  Validation: tests must prove no input value appears in any report format.

## MVP scope

- Parse one versioned JSON scenario with bounded input and explicit timestamps.
- Process `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`, `Max-Age`, and
  `Expires`, plus `__Secure-` and `__Host-` prefix requirements.
- Evaluate HTTP and non-HTTP retrieval against explicit same-site context.
- Assert expected store/reject and sent-cookie-name outcomes.
- Produce deterministic terminal, JSON, Markdown, and script-free HTML reports.
- Ship a passing redirect flow and a deliberately failing regression fixture.

## Not doing

- Reading browser profiles, HAR files, DevTools sessions, or real Cookie headers:
  authentication material must not enter the tool accidentally.
- Public Suffix List resolution: v0.1 does not claim browser-complete Domain
  admission and will surface this boundary in reports.
- Partitioned Cookies/CHIPS, eviction policy, quotas, First-Party Sets, vendor
  privacy policy, or browser-specific compatibility modes.
- Network requests, live browser automation, cookie editing, or replay against a
  real site.
- A hosted service or dashboard-only UI.

## Open questions after v0.1

- Whether Web Platform Tests can become an optional conformance fixture source.
- Whether a Public Suffix List adapter is worth the update and supply-chain cost.
- Whether a GitHub Action wrapper would materially improve adoption.

