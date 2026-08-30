from __future__ import annotations

from datetime import UTC, datetime, timedelta

from jartrace.engine import run_scenario
from jartrace.model import RequestEvent, Scenario, SetEvent

NOW = datetime(2026, 1, 1, tzinfo=UTC)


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
