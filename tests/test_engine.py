from __future__ import annotations

from datetime import UTC, datetime, timedelta

from jartrace.engine import run_scenario
from jartrace.model import (
    RequestEvent,
    SameSiteContext,
    Scenario,
    SetEvent,
    Source,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def one_cookie_request(
    header: str,
    *,
    context: SameSiteContext,
    method: str = "GET",
    source: Source = "http",
    request_url: str = "https://app.example.test/",
) -> tuple[tuple[str, ...], str]:
    scenario = Scenario(
        schema_version=1,
        name="retrieval rule",
        events=(
            SetEvent(
                id="set",
                at=NOW,
                url="https://app.example.test/",
                set_cookie=header,
                source="http",
                expect="stored",
            ),
            RequestEvent(
                id="request",
                at=NOW + timedelta(seconds=1),
                url=request_url,
                method=method,
                source=source,
                same_site_context=context,
                expect_sent=None,
            ),
        ),
    )

    result = run_scenario(scenario)
    request = result.events[1]
    assert isinstance(request.actual, tuple)
    return request.actual, request.decisions[0].rule_id


def test_stores_and_sends_protected_host_cookie_without_value_leakage() -> None:
    secret = "synthetic-secret-must-not-leak"
    scenario = Scenario(
        schema_version=1,
        name="protected session",
        events=(
            SetEvent(
                id="set-session",
                at=NOW,
                url="https://app.example.test/login",
                set_cookie=f"__Host-session={secret}; Path=/; Secure; HttpOnly; SameSite=Lax",
                source="http",
                expect="stored",
            ),
            RequestEvent(
                id="load-home",
                at=NOW + timedelta(seconds=1),
                url="https://app.example.test/home",
                method="GET",
                source="http",
                same_site_context="same-site",
                expect_sent=("__Host-session",),
            ),
        ),
    )

    result = run_scenario(scenario)

    assert result.passed is True
    assert result.mismatch_count == 0
    assert result.events[0].actual == "stored"
    assert result.events[0].decisions[0].rule_id == "JT100"
    assert result.events[1].actual == ("__Host-session",)
    assert result.events[1].decisions[0].rule_id == "JT200"
    assert secret not in repr(result)


def test_rejected_set_event_can_be_an_expected_success() -> None:
    scenario = Scenario(
        schema_version=1,
        name="reject insecure prefix",
        events=(
            SetEvent(
                id="bad-prefix",
                at=NOW,
                url="https://app.example.test/",
                set_cookie="__Secure-session=hidden",
                source="http",
                expect="rejected",
            ),
        ),
    )

    result = run_scenario(scenario)

    assert result.passed is True
    assert result.events[0].actual == "rejected"
    assert result.events[0].decisions[0].rule_id == "JT005"


def test_expectation_mismatch_fails_the_result() -> None:
    scenario = Scenario(
        schema_version=1,
        name="wrong expectation",
        events=(
            SetEvent(
                id="bad-prefix",
                at=NOW,
                url="https://app.example.test/",
                set_cookie="__Secure-session=hidden",
                source="http",
                expect="stored",
            ),
        ),
    )

    result = run_scenario(scenario)

    assert result.passed is False
    assert result.mismatch_count == 1
    assert result.events[0].matched is False


def test_replaces_and_deletes_the_same_storage_key() -> None:
    scenario = Scenario(
        schema_version=1,
        name="lifecycle",
        events=(
            SetEvent(
                id="set-first",
                at=NOW,
                url="https://app.example.test/account/login",
                set_cookie="sid=first; Path=/account",
                source="http",
                expect="stored",
            ),
            SetEvent(
                id="replace",
                at=NOW + timedelta(seconds=1),
                url="https://app.example.test/account/login",
                set_cookie="sid=second; Path=/account",
                source="http",
                expect="replaced",
            ),
            SetEvent(
                id="delete",
                at=NOW + timedelta(seconds=2),
                url="https://app.example.test/account/login",
                set_cookie="sid=gone; Path=/account; Max-Age=0",
                source="http",
                expect="deleted",
            ),
            RequestEvent(
                id="after-delete",
                at=NOW + timedelta(seconds=3),
                url="https://app.example.test/account/profile",
                method="GET",
                source="http",
                same_site_context="same-site",
                expect_sent=(),
            ),
        ),
    )

    result = run_scenario(scenario)

    assert result.passed is True
    assert tuple(event.actual for event in result.events) == (
        "stored",
        "replaced",
        "deleted",
        (),
    )


def test_expired_cookie_is_removed_before_a_later_set_event() -> None:
    scenario = Scenario(
        schema_version=1,
        name="expire before set",
        events=(
            SetEvent(
                id="short-lived",
                at=NOW,
                url="https://app.example.test/",
                set_cookie="sid=first; Max-Age=1",
                source="http",
                expect="stored",
            ),
            SetEvent(
                id="after-expiry",
                at=NOW + timedelta(seconds=2),
                url="https://app.example.test/",
                set_cookie="sid=second",
                source="http",
                expect="stored",
            ),
        ),
    )

    result = run_scenario(scenario)

    assert result.passed is True
    assert result.events[1].actual == "stored"


def test_expired_cookie_is_reason_coded_and_not_sent() -> None:
    scenario = Scenario(
        schema_version=1,
        name="expire before request",
        events=(
            SetEvent(
                id="short-lived",
                at=NOW,
                url="https://app.example.test/",
                set_cookie="sid=first; Max-Age=1",
                source="http",
                expect="stored",
            ),
            RequestEvent(
                id="after-expiry",
                at=NOW + timedelta(seconds=2),
                url="https://app.example.test/",
                method="GET",
                source="http",
                same_site_context="same-site",
                expect_sent=(),
            ),
        ),
    )

    result = run_scenario(scenario)

    assert result.passed is True
    assert result.events[1].decisions[0].rule_id == "JT205"
    assert result.events[1].decisions[0].outcome == "expired"


def test_samesite_retrieval_matrix_is_reason_coded() -> None:
    cases: list[tuple[str, SameSiteContext, str, tuple[str, ...], str]] = [
        ("sid=hidden; SameSite=Strict", "cross-site-top-level", "GET", (), "JT206"),
        ("sid=hidden; SameSite=Lax", "cross-site-top-level", "GET", ("sid",), "JT200"),
        ("sid=hidden; SameSite=Lax", "cross-site-top-level", "POST", (), "JT207"),
        ("sid=hidden; SameSite=Lax", "cross-site-subresource", "GET", (), "JT207"),
        ("sid=hidden", "cross-site-subresource", "GET", (), "JT207"),
        (
            "sid=hidden; SameSite=None; Secure",
            "cross-site-subresource",
            "GET",
            ("sid",),
            "JT200",
        ),
    ]

    for header, context, method, expected, rule_id in cases:
        assert one_cookie_request(header, context=context, method=method) == (
            expected,
            rule_id,
        )


def test_httponly_blocks_non_http_retrieval() -> None:
    actual, rule_id = one_cookie_request(
        "sid=hidden; HttpOnly",
        context="same-site",
        source="non-http",
    )

    assert actual == ()
    assert rule_id == "JT204"


def test_non_http_api_cannot_replace_existing_httponly_cookie() -> None:
    scenario = Scenario(
        schema_version=1,
        name="protected replacement",
        events=(
            SetEvent(
                id="http-set",
                at=NOW,
                url="https://app.example.test/",
                set_cookie="sid=hidden; HttpOnly",
                source="http",
                expect="stored",
            ),
            SetEvent(
                id="script-replace",
                at=NOW + timedelta(seconds=1),
                url="https://app.example.test/",
                set_cookie="sid=other",
                source="non-http",
                expect="rejected",
            ),
        ),
    )

    result = run_scenario(scenario)

    assert result.passed is True
    assert result.events[1].decisions[0].rule_id == "JT008"


def test_sent_cookie_order_is_longer_path_then_older_creation() -> None:
    scenario = Scenario(
        schema_version=1,
        name="header order",
        events=(
            SetEvent(
                id="root",
                at=NOW,
                url="https://app.example.test/",
                set_cookie="root=hidden; Path=/",
                source="http",
                expect="stored",
            ),
            SetEvent(
                id="account-first",
                at=NOW + timedelta(seconds=1),
                url="https://app.example.test/account",
                set_cookie="account-first=hidden; Path=/account",
                source="http",
                expect="stored",
            ),
            SetEvent(
                id="account-second",
                at=NOW + timedelta(seconds=2),
                url="https://app.example.test/account",
                set_cookie="account-second=hidden; Path=/account",
                source="http",
                expect="stored",
            ),
            RequestEvent(
                id="request",
                at=NOW + timedelta(seconds=3),
                url="https://app.example.test/account/profile",
                method="GET",
                source="http",
                same_site_context="same-site",
                expect_sent=("account-first", "account-second", "root"),
            ),
        ),
    )

    result = run_scenario(scenario)

    assert result.passed is True
    assert result.events[-1].actual == ("account-first", "account-second", "root")


def test_domain_path_and_secure_retrieval_blocks_are_reason_coded() -> None:
    cases = [
        (
            "sid=hidden; Domain=example.test",
            "https://other.test/",
            "JT201",
        ),
        ("sid=hidden; Path=/account", "https://app.example.test/public", "JT202"),
        ("sid=hidden; Secure", "http://app.example.test/", "JT203"),
    ]

    for header, request_url, rule_id in cases:
        assert one_cookie_request(
            header,
            context="same-site",
            request_url=request_url,
        ) == ((), rule_id)


def test_insecure_origin_cannot_overlay_existing_secure_cookie() -> None:
    scenario = Scenario(
        schema_version=1,
        name="secure overlay",
        events=(
            SetEvent(
                id="secure",
                at=NOW,
                url="https://app.example.test/login",
                set_cookie="sid=secure; Path=/login; Secure",
                source="http",
                expect="stored",
            ),
            SetEvent(
                id="overlay",
                at=NOW + timedelta(seconds=1),
                url="http://app.example.test/login/reset",
                set_cookie="sid=insecure; Path=/login/reset",
                source="http",
                expect="rejected",
            ),
        ),
    )

    result = run_scenario(scenario)

    assert result.passed is True
    assert result.events[1].decisions[0].rule_id == "JT009"


def test_insecure_cookie_outside_secure_path_is_still_allowed() -> None:
    scenario = Scenario(
        schema_version=1,
        name="non-overlapping path",
        events=(
            SetEvent(
                id="secure",
                at=NOW,
                url="https://app.example.test/login",
                set_cookie="sid=secure; Path=/login; Secure",
                source="http",
                expect="stored",
            ),
            SetEvent(
                id="separate",
                at=NOW + timedelta(seconds=1),
                url="http://app.example.test/",
                set_cookie="sid=insecure; Path=/",
                source="http",
                expect="stored",
            ),
        ),
    )

    assert run_scenario(scenario).passed is True
