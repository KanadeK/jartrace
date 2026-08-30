from __future__ import annotations

from datetime import UTC, datetime

import pytest

from jartrace.cookies import (
    CookieRejected,
    default_path,
    domain_matches,
    parse_set_cookie,
    path_matches,
)
from jartrace.model import SetEvent

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def set_event(header: str, *, url: str = "https://app.example.test/login") -> SetEvent:
    return SetEvent(
        id="set-cookie",
        at=NOW,
        url=url,
        set_cookie=header,
        source="http",
        expect=None,
    )


def test_parses_valid_host_prefixed_cookie_without_exposing_value() -> None:
    parsed = parse_set_cookie(
        set_event("__Host-session=synthetic-secret; Path=/; Secure; HttpOnly; SameSite=Lax")
    )

    assert parsed.cookie.name == "__Host-session"
    assert parsed.cookie.domain == "app.example.test"
    assert parsed.cookie.path == "/"
    assert parsed.cookie.host_only is True
    assert parsed.cookie.secure is True
    assert parsed.cookie.http_only is True
    assert parsed.cookie.same_site == "Lax"
    assert "synthetic-secret" not in repr(parsed)


@pytest.mark.parametrize(
    ("header", "url", "rule_id"),
    [
        ("sid=value; Secure", "http://app.example.test/", "JT003"),
        ("__Secure-sid=value", "https://app.example.test/", "JT005"),
        ("__Host-sid=value; Secure; Path=/account", "https://app.example.test/", "JT006"),
        (
            "__Host-sid=value; Secure; Path=/; Domain=app.example.test",
            "https://app.example.test/",
            "JT006",
        ),
        ("sid=value; SameSite=None", "https://app.example.test/", "JT004"),
    ],
)
def test_rejects_cookie_security_contract_violations(
    header: str,
    url: str,
    rule_id: str,
) -> None:
    with pytest.raises(CookieRejected) as raised:
        parse_set_cookie(set_event(header, url=url))

    assert raised.value.rule_id == rule_id
    assert "value" not in str(raised.value)


def test_rejects_httponly_cookie_from_non_http_api() -> None:
    event = SetEvent(
        id="script-set",
        at=NOW,
        url="https://app.example.test/",
        set_cookie="session=synthetic-secret; HttpOnly",
        source="non-http",
        expect=None,
    )

    with pytest.raises(CookieRejected) as raised:
        parse_set_cookie(event)

    assert raised.value.rule_id == "JT007"


@pytest.mark.parametrize(
    ("request_path", "expected"),
    [
        ("", "/"),
        ("/", "/"),
        ("/account", "/"),
        ("/account/", "/account"),
        ("/account/login", "/account"),
    ],
)
def test_derives_default_path(request_path: str, expected: str) -> None:
    assert default_path(request_path) == expected


@pytest.mark.parametrize(
    ("request_path", "cookie_path", "expected"),
    [
        ("/account", "/account", True),
        ("/account/profile", "/account", True),
        ("/accounting", "/account", False),
        ("/accounting", "/", True),
    ],
)
def test_matches_path_at_segment_boundaries(
    request_path: str,
    cookie_path: str,
    expected: bool,
) -> None:
    assert path_matches(request_path, cookie_path) is expected


def test_domain_cookie_records_public_suffix_limitation() -> None:
    parsed = parse_set_cookie(
        set_event(
            "sid=hidden; Domain=example.test",
            url="https://app.example.test/account/login",
        )
    )

    assert parsed.cookie.domain == "example.test"
    assert parsed.cookie.host_only is False
    assert parsed.cookie.path == "/account"
    assert parsed.notes == ("JT090 Domain cookie not checked against the Public Suffix List",)
    assert domain_matches("api.example.test", parsed.cookie.domain) is True
    assert domain_matches("badexample.test", parsed.cookie.domain) is False


def test_rejects_domain_outside_response_host() -> None:
    with pytest.raises(CookieRejected) as raised:
        parse_set_cookie(set_event("sid=hidden; Domain=other.test"))

    assert raised.value.rule_id == "JT002"


def test_max_age_takes_precedence_over_expires() -> None:
    parsed = parse_set_cookie(
        set_event("sid=hidden; Max-Age=30; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
    )

    assert parsed.cookie.expires_at == datetime(2026, 1, 1, 0, 0, 30, tzinfo=UTC)


@pytest.mark.parametrize(
    "header",
    [
        "missing-pair",
        "bad name=hidden",
        "sid=contains space",
    ],
)
def test_rejects_malformed_cookie_pairs(header: str) -> None:
    with pytest.raises(CookieRejected) as raised:
        parse_set_cookie(set_event(header))

    assert raised.value.rule_id == "JT001"


def test_parses_quoted_value_without_exposing_it() -> None:
    parsed = parse_set_cookie(set_event('sid="synthetic-quoted"'))

    assert parsed.cookie.name == "sid"
    assert "synthetic-quoted" not in repr(parsed)


def test_invalid_and_extension_attributes_produce_scope_notes() -> None:
    parsed = parse_set_cookie(
        set_event(
            "sid=hidden;; Max-Age=soon; Expires=never; SameSite=Future; Priority=High; Partitioned"
        )
    )

    assert parsed.cookie.same_site == "Default"
    assert parsed.cookie.expires_at is None
    assert set(parsed.notes) == {
        "JT091 ignored extension attribute: priority",
        "JT091 ignored extension attribute: partitioned",
        "JT091 invalid Max-Age ignored",
        "JT091 invalid Expires ignored",
        "JT091 unknown SameSite treated as Default",
    }


@pytest.mark.parametrize("domain", ["", "例.test"])
def test_rejects_empty_or_non_ascii_domain(domain: str) -> None:
    with pytest.raises(CookieRejected) as raised:
        parse_set_cookie(set_event(f"sid=hidden; Domain={domain}"))

    assert raised.value.rule_id == "JT001"
