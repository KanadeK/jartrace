# Architecture

JarTrace is one linear pipeline with one authority at each stage:

```text
untrusted JSON
    -> scenario.py (size, shape, URL, ordering authority)
    -> engine.py + cookies.py (store/retrieval authority)
    -> TraceResult in model.py (value-free observation authority)
    -> reports.py (terminal/JSON/Markdown/HTML projections)
    -> cli.py (exit-code and output transaction boundary)
```

There is no fallback parser, alternate store, browser adapter, or network path.

## Data ownership

`Cookie` is the only record containing a value. It is private to the in-memory
engine and excludes that field from `repr`. Every decision copied into
`TraceResult` contains only the Cookie name, outcome, stable rule ID, reason,
Domain, and Path. All report formats consume `TraceResult`; they cannot reach the
store or the original Set-Cookie line.

`scenario.py` is the runtime validation authority. `jartrace schema` exports the
same limits and choice sets for editor/CI integration, while runtime validation
also enforces semantic facts JSON Schema cannot express here: chronological
order, unique event IDs, credential-free HTTP(S) URLs, and Domain behavior.

## Store identity and time

The storage key is name + canonical Domain + host-only flag + Path. Replacement
preserves the original creation time. Before every event, expired entries leave
the store with `JT205`; this prevents an expired record from turning a later set
into a false replacement.

Request selection applies host/Domain, Path, Secure, HttpOnly, and SameSite in a
fixed order. Eligible records are sorted by descending Path length, then ascending
creation time. Expectations compare against that ordered name tuple.

## Output transaction

All three file projections are rendered in memory before filesystem mutation.
JarTrace then creates a temporary sibling directory, writes the complete bundle,
and renames it to the requested destination. A pre-existing destination is an
error. This makes the final directory the commit point and prevents partially
formatted evidence from looking complete.

## Scope boundary

The caller supplies `same_site_context` for retrieval events. Set events do not
carry the document/request context needed to model SameSite creation rejection.
Domain matching does not consult the Public Suffix List and emits `JT090`. These
are explicit non-goals rather than silent browser guesses. Adding browser
profiles, network captures, or a PSL is a future architecture decision, not a
compatibility shim for v0.1.
