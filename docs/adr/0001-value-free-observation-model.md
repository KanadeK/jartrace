# ADR 0001: Value-free observation model

- Status: accepted
- Date: 2026-08-30

## Context

JarTrace must parse a Cookie value to model replacement and deletion, but reports
must be safe to commit or attach to CI. Redacting strings at four rendering sites
would create four opportunities for a missed field or future regression.

## Decision

Cookie values stay only in the engine's private `Cookie` record. The public
`Decision`, `EventResult`, and `TraceResult` records have no field capable of
carrying a value or original Set-Cookie line. Every report projection accepts a
`TraceResult`, never the scenario or store.

## Consequences

- A report cannot show or compare Cookie values; this is intentional.
- Adding a value-bearing observation would require reversing this ADR and a
  security review.
- Names, Domain, and Path remain visible because they are required to explain
  matching; users should still keep all scenario data synthetic.
