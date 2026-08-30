"""Deterministic Cookie store and retrieval event engine."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from urllib.parse import urlsplit

from jartrace.cookies import (
    Cookie,
    CookieRejected,
    canonical_host,
    domain_matches,
    parse_set_cookie,
    path_matches,
)
from jartrace.model import (
    Decision,
    DecisionOutcome,
    EventResult,
    RequestEvent,
    Scenario,
    SetEvent,
    TraceResult,
)

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}


def _matched(expected: object | None, actual: object) -> bool | None:
    return None if expected is None else expected == actual


def _decision(
    cookie: Cookie,
    outcome: DecisionOutcome,
    rule_id: str,
    reason: str,
) -> Decision:
    return Decision(
        cookie_name=cookie.name,
        outcome=outcome,
        rule_id=rule_id,
        reason=reason,
        domain=cookie.domain,
        path=cookie.path,
    )


def _overlays_secure_cookie(
    event: SetEvent,
    cookie: Cookie,
    store: dict[tuple[str, str, bool, str], Cookie],
) -> bool:
    if cookie.secure or urlsplit(event.url).scheme == "https":
        return False
    return any(
        existing.name == cookie.name
        and existing.secure
        and (
            domain_matches(existing.domain, cookie.domain)
            or domain_matches(cookie.domain, existing.domain)
        )
        and path_matches(cookie.path, existing.path)
        for existing in store.values()
    )


def _set_result(event: SetEvent, store: dict[tuple[str, str, bool, str], Cookie]) -> EventResult:
    try:
        parsed = parse_set_cookie(event)
    except CookieRejected as exc:
        actual = "rejected"
        decision = Decision(
            cookie_name=exc.cookie_name,
            outcome="rejected",
            rule_id=exc.rule_id,
            reason=exc.reason,
        )
        return EventResult(
            id=event.id,
            at=event.at,
            type="set",
            expected=event.expect,
            actual=actual,
            matched=_matched(event.expect, actual),
            decisions=(decision,),
        )

    cookie = parsed.cookie
    existing = store.get(cookie.key)
    if _overlays_secure_cookie(event, cookie, store):
        actual = "rejected"
        decision = _decision(
            cookie,
            "rejected",
            "JT009",
            "An insecure origin cannot overlay an existing Secure Cookie",
        )
    elif existing is not None and existing.http_only and event.source == "non-http":
        actual = "rejected"
        decision = _decision(
            cookie,
            "rejected",
            "JT008",
            "A non-HTTP API cannot replace an existing HttpOnly Cookie",
        )
    elif cookie.expires_at is not None and cookie.expires_at <= event.at:
        store.pop(cookie.key, None)
        actual = "deleted"
        decision = _decision(cookie, "deleted", "JT102", "Cookie deletion removed its storage key")
    elif existing is None:
        store[cookie.key] = cookie
        actual = "stored"
        decision = _decision(cookie, "stored", "JT100", "Cookie accepted into the store")
    else:
        store[cookie.key] = replace(cookie, creation_time=existing.creation_time)
        actual = "replaced"
        decision = _decision(cookie, "replaced", "JT101", "Cookie replaced the same storage key")

    return EventResult(
        id=event.id,
        at=event.at,
        type="set",
        expected=event.expect,
        actual=actual,
        matched=_matched(event.expect, actual),
        decisions=(decision,),
        notes=parsed.notes,
    )


def _request_decision(event: RequestEvent, cookie: Cookie) -> Decision:
    parsed_url = urlsplit(event.url)
    assert parsed_url.hostname is not None
    host = canonical_host(parsed_url.hostname)
    request_path = parsed_url.path or "/"
    if cookie.host_only and host != cookie.domain:
        return _decision(cookie, "blocked", "JT201", "Host-only Cookie does not match request host")
    if not cookie.host_only and not domain_matches(host, cookie.domain):
        return _decision(cookie, "blocked", "JT201", "Domain Cookie does not match request host")
    if not path_matches(request_path, cookie.path):
        return _decision(cookie, "blocked", "JT202", "Cookie Path does not match request path")
    if cookie.secure and parsed_url.scheme != "https":
        return _decision(cookie, "blocked", "JT203", "Secure Cookie requires an HTTPS request")
    if cookie.http_only and event.source == "non-http":
        return _decision(cookie, "blocked", "JT204", "HttpOnly Cookie excludes non-HTTP retrieval")
    if event.same_site_context != "same-site":
        if cookie.same_site == "Strict":
            return _decision(
                cookie,
                "blocked",
                "JT206",
                "SameSite=Strict blocks cross-site retrieval",
            )
        if cookie.same_site in {"Lax", "Default"} and (
            event.same_site_context != "cross-site-top-level" or event.method not in _SAFE_METHODS
        ):
            return _decision(
                cookie,
                "blocked",
                "JT207",
                "SameSite=Lax blocks this cross-site request context",
            )
    return _decision(cookie, "sent", "JT200", "Cookie is eligible for this retrieval")


def _request_result(
    event: RequestEvent,
    store: dict[tuple[str, str, bool, str], Cookie],
) -> EventResult:
    decisions: list[Decision] = []
    eligible: list[Cookie] = []
    for cookie in store.values():
        decision = _request_decision(event, cookie)
        decisions.append(decision)
        if decision.outcome == "sent":
            eligible.append(cookie)

    eligible.sort(key=lambda item: (-len(item.path), item.creation_time))
    actual = tuple(cookie.name for cookie in eligible)
    return EventResult(
        id=event.id,
        at=event.at,
        type="request",
        expected=event.expect_sent,
        actual=actual,
        matched=_matched(event.expect_sent, actual),
        decisions=tuple(decisions),
    )


def _expire_before(
    at: datetime,
    store: dict[tuple[str, str, bool, str], Cookie],
) -> tuple[Decision, ...]:
    decisions: list[Decision] = []
    for key, cookie in tuple(store.items()):
        if cookie.expires_at is not None and cookie.expires_at <= at:
            decisions.append(
                _decision(cookie, "expired", "JT205", "Cookie expired before this event")
            )
            del store[key]
    return tuple(decisions)


def run_scenario(scenario: Scenario) -> TraceResult:
    """Execute one validated scenario and return a value-redacted trace."""

    store: dict[tuple[str, str, bool, str], Cookie] = {}
    event_results: list[EventResult] = []
    notes: list[str] = []
    for event in scenario.events:
        expired = _expire_before(event.at, store)
        if isinstance(event, SetEvent):
            result = _set_result(event, store)
        else:
            result = _request_result(event, store)
        if expired:
            result = replace(result, decisions=expired + result.decisions)
        event_results.append(result)
        for note in result.notes:
            if note not in notes:
                notes.append(note)

    mismatches = sum(result.matched is False for result in event_results)
    return TraceResult(
        schema_version=1,
        scenario_name=scenario.name,
        events=tuple(event_results),
        mismatch_count=mismatches,
        notes=tuple(notes),
    )
