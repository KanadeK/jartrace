# JarTrace rule catalog

Rule IDs are stable within the `1.x` scenario schema. Wording may become clearer,
but an ID keeps the same decision meaning. Cookie values are never part of a
decision.

## Storage validation

| ID | Outcome | Meaning |
| --- | --- | --- |
| `JT001` | rejected | The Cookie pair, Domain syntax, or another parsed field is invalid. |
| `JT002` | rejected | The Domain attribute does not domain-match the response host. |
| `JT003` | rejected | A Secure Cookie was received from an insecure origin. |
| `JT004` | rejected | SameSite=None is missing Secure. |
| `JT005` | rejected | A `__Secure-` name does not meet its HTTPS/Secure contract. |
| `JT006` | rejected | A `__Host-` name lacks HTTPS, Secure, host-only scope, or explicit Path=/. |
| `JT007` | rejected | A non-HTTP API attempted to create an HttpOnly Cookie. |
| `JT008` | rejected | A non-HTTP API attempted to replace an existing HttpOnly Cookie. |
| `JT009` | rejected | An insecure origin attempted to overlay an existing Secure Cookie with the same name and overlapping Domain/Path scope. |

## Scope notes

| ID | Meaning |
| --- | --- |
| `JT090` | A Domain Cookie passed suffix matching, but JarTrace did not consult the Public Suffix List. |
| `JT091` | An extension, invalid/oversized attribute, or overlong expiry was normalized under the documented parsing rules. |

Notes disclose a boundary; they do not silently change an outcome.

## Storage transitions

| ID | Outcome | Meaning |
| --- | --- | --- |
| `JT100` | stored | A new name/domain/host-only/path key entered the store. |
| `JT101` | replaced | A Cookie replaced the same storage key and retained its creation time. |
| `JT102` | deleted | Non-positive Max-Age or an already-expired date removed the storage key. |

## Retrieval decisions

| ID | Outcome | Meaning |
| --- | --- | --- |
| `JT200` | sent | The Cookie is eligible for this synthetic request. |
| `JT201` | blocked | Host-only or Domain scope does not match the request host. |
| `JT202` | blocked | Path does not match at the required boundary. |
| `JT203` | blocked | Secure excludes this HTTP request. |
| `JT204` | blocked | HttpOnly excludes this non-HTTP retrieval. |
| `JT205` | expired | Expiry removed the Cookie before the current event. |
| `JT206` | blocked | SameSite=Strict excludes a cross-site request. |
| `JT207` | blocked | SameSite=Lax or Default excludes this cross-site context/method. |

Eligible Cookies are ordered by longer Path first and then older creation time.
SameSite=None has no SameSite retrieval block, but storage requires Secure.
JarTrace does not model the context-dependent SameSite checks that browsers apply
while creating Lax, Strict, or Default Cookies from cross-site responses.

## Deliberate policy boundary

JarTrace v0.1 validates Domain by syntactic host suffix only. It does not claim
that a browser would accept a public-suffix Domain such as a registry boundary.
Every accepted Domain Cookie therefore carries `JT090`; browser testing remains
the authority beyond this scope.
