"""Strict JSON boundary for JarTrace scenarios."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Any, NoReturn, cast
from urllib.parse import urlsplit

from jartrace.model import (
    Event,
    RequestEvent,
    SameSiteContext,
    Scenario,
    SetEvent,
    SetExpectation,
    Source,
)

MAX_SCENARIO_BYTES = 2 * 1024 * 1024
MAX_EVENTS = 10_000
MAX_NAME_LENGTH = 200
MAX_ID_LENGTH = 100
MAX_URL_LENGTH = 2_048
MAX_HEADER_LENGTH = 16 * 1024
MAX_COOKIE_NAME_LENGTH = 256
MAX_POTENTIAL_EVALUATIONS = 100_000

_UTC_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
_METHOD = re.compile(r"^[A-Z]+$")
_HOST_LABEL = re.compile(r"^[A-Za-z0-9-]+$")
_SOURCE_VALUES = {"http", "non-http"}
_SET_EXPECTATIONS = {"stored", "replaced", "deleted", "rejected"}
_SAME_SITE_CONTEXTS = {
    "same-site",
    "cross-site-top-level",
    "cross-site-subresource",
}

SCENARIO_SCHEMA: dict[str, object] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "JarTrace scenario v1",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "name", "events"],
    "properties": {
        "schema_version": {"const": 1},
        "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH},
        "events": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_EVENTS,
            "items": {
                "oneOf": [
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["id", "at", "type", "url", "set_cookie", "source"],
                        "properties": {
                            "id": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_ID_LENGTH,
                            },
                            "at": {"type": "string", "pattern": _UTC_TIMESTAMP.pattern},
                            "type": {"const": "set"},
                            "url": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_URL_LENGTH,
                            },
                            "set_cookie": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_HEADER_LENGTH,
                            },
                            "source": {"enum": sorted(_SOURCE_VALUES)},
                            "expect": {"enum": sorted(_SET_EXPECTATIONS)},
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [
                            "id",
                            "at",
                            "type",
                            "url",
                            "method",
                            "source",
                            "same_site_context",
                        ],
                        "properties": {
                            "id": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_ID_LENGTH,
                            },
                            "at": {"type": "string", "pattern": _UTC_TIMESTAMP.pattern},
                            "type": {"const": "request"},
                            "url": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_URL_LENGTH,
                            },
                            "method": {
                                "type": "string",
                                "pattern": _METHOD.pattern,
                                "maxLength": 16,
                            },
                            "source": {"enum": sorted(_SOURCE_VALUES)},
                            "same_site_context": {"enum": sorted(_SAME_SITE_CONTEXTS)},
                            "expect_sent": {
                                "type": "array",
                                "items": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": MAX_COOKIE_NAME_LENGTH,
                                },
                            },
                        },
                    },
                ]
            },
        },
    },
}


class ScenarioError(ValueError):
    """Raised when a scenario cannot be trusted as JarTrace input."""


class _DuplicateKey(ValueError):
    pass


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(key)
        result[key] = value
    return result


def _fail(message: str) -> NoReturn:
    raise ScenarioError(message)


def _strict_keys(
    value: Mapping[str, object],
    *,
    allowed: set[str],
    required: set[str],
    context: str,
) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        _fail(f"{context} has unknown key: {unknown[0]}")
    missing = sorted(required - set(value))
    if missing:
        _fail(f"{context} is missing required key: {missing[0]}")


def _string(value: object, *, field: str, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        _fail(f"{field} must be a non-empty string of at most {maximum} characters")
    return value


def _choice(
    value: object,
    *,
    field: str,
    choices: set[str],
) -> str:
    if not isinstance(value, str) or value not in choices:
        _fail(f"{field} must be one of: {', '.join(sorted(choices))}")
    return value


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or _UTC_TIMESTAMP.fullmatch(value) is None:
        _fail("at must be an ISO-8601 UTC timestamp ending in Z")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        _fail("at must be a valid ISO-8601 UTC timestamp ending in Z")


def _url(value: object) -> str:
    text = _string(value, field="url", maximum=MAX_URL_LENGTH)
    try:
        parsed = urlsplit(text)
        _ = parsed.port
    except ValueError:
        _fail("url must use http or https and include a host")
    if parsed.scheme not in {"http", "https"} or parsed.hostname is None:
        _fail("url must use http or https and include a host")
    if parsed.username is not None or parsed.password is not None:
        _fail("url must not include credentials")
    try:
        ascii_host = parsed.hostname.encode("idna").decode("ascii").removesuffix(".")
    except UnicodeError:
        _fail("url host must be a valid hostname or IP address")
    try:
        ip_address(ascii_host)
    except ValueError:
        labels = ascii_host.split(".")
        if len(ascii_host) > 253 or any(
            not label
            or len(label) > 63
            or _HOST_LABEL.fullmatch(label) is None
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        ):
            _fail("url host must be a valid hostname or IP address")
    return text


def _event_mapping(value: object, index: int) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        _fail(f"events[{index}] must be an object with string keys")
    return cast(Mapping[str, object], value)


def _source(value: object) -> Source:
    return cast(Source, _choice(value, field="source", choices=_SOURCE_VALUES))


def _set_event(raw: Mapping[str, object], event_id: str, at: datetime) -> SetEvent:
    allowed = {"id", "at", "type", "url", "set_cookie", "source", "expect"}
    _strict_keys(
        raw,
        allowed=allowed,
        required=allowed - {"expect"},
        context=f"event {event_id}",
    )
    expectation: SetExpectation | None = None
    if "expect" in raw:
        expectation = cast(
            SetExpectation,
            _choice(
                raw["expect"],
                field=f"event {event_id} expect",
                choices=_SET_EXPECTATIONS,
            ),
        )
    return SetEvent(
        id=event_id,
        at=at,
        url=_url(raw["url"]),
        set_cookie=_string(
            raw["set_cookie"],
            field=f"event {event_id} set_cookie",
            maximum=MAX_HEADER_LENGTH,
        ),
        source=_source(raw["source"]),
        expect=expectation,
    )


def _expected_names(value: object, event_id: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        _fail(f"event {event_id} expect_sent must be an array")
    names = tuple(
        _string(
            name,
            field=f"event {event_id} expect_sent item",
            maximum=MAX_COOKIE_NAME_LENGTH,
        )
        for name in value
    )
    return names


def _request_event(raw: Mapping[str, object], event_id: str, at: datetime) -> RequestEvent:
    allowed = {
        "id",
        "at",
        "type",
        "url",
        "method",
        "source",
        "same_site_context",
        "expect_sent",
    }
    _strict_keys(
        raw,
        allowed=allowed,
        required=allowed - {"expect_sent"},
        context=f"event {event_id}",
    )
    method = _string(raw["method"], field=f"event {event_id} method", maximum=16)
    if _METHOD.fullmatch(method) is None:
        _fail(f"event {event_id} method must contain uppercase ASCII letters")
    expected = None
    if "expect_sent" in raw:
        expected = _expected_names(raw["expect_sent"], event_id)
    return RequestEvent(
        id=event_id,
        at=at,
        url=_url(raw["url"]),
        method=method,
        source=_source(raw["source"]),
        same_site_context=cast(
            SameSiteContext,
            _choice(
                raw["same_site_context"],
                field=f"event {event_id} same_site_context",
                choices=_SAME_SITE_CONTEXTS,
            ),
        ),
        expect_sent=expected,
    )


def _event(raw_value: object, index: int) -> Event:
    raw = _event_mapping(raw_value, index)
    event_id = _string(raw.get("id"), field=f"events[{index}] id", maximum=MAX_ID_LENGTH)
    event_type = raw.get("type")
    at = _timestamp(raw.get("at"))
    if event_type == "set":
        return _set_event(raw, event_id, at)
    if event_type == "request":
        return _request_event(raw, event_id, at)
    _fail(f"event {event_id} type must be set or request")


def load_scenario(path: Path) -> Scenario:
    """Read and strictly validate one JarTrace JSON scenario."""

    try:
        if path.stat().st_size > MAX_SCENARIO_BYTES:
            _fail(f"scenario exceeds {MAX_SCENARIO_BYTES} bytes")
        text = path.read_text(encoding="utf-8")
    except ScenarioError:
        raise
    except (OSError, UnicodeError) as exc:
        raise ScenarioError(f"unable to read scenario: {exc.__class__.__name__}") from exc

    try:
        loaded = json.loads(text, object_pairs_hook=_object_without_duplicates)
    except _DuplicateKey as exc:
        raise ScenarioError(f"duplicate JSON key: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ScenarioError(f"invalid JSON at line {exc.lineno}, column {exc.colno}") from exc

    if not isinstance(loaded, Mapping) or not all(isinstance(key, str) for key in loaded):
        _fail("scenario must be a JSON object with string keys")
    raw = cast(Mapping[str, object], loaded)
    _strict_keys(
        raw,
        allowed={"schema_version", "name", "events"},
        required={"schema_version", "name", "events"},
        context="scenario",
    )
    if raw["schema_version"] != 1 or isinstance(raw["schema_version"], bool):
        _fail("schema_version must be 1")
    name = _string(raw["name"], field="name", maximum=MAX_NAME_LENGTH)
    raw_events = raw["events"]
    if not isinstance(raw_events, list) or not raw_events:
        _fail("events must contain at least one event")
    if len(raw_events) > MAX_EVENTS:
        _fail(f"events must contain at most {MAX_EVENTS} events")

    events = tuple(_event(value, index) for index, value in enumerate(raw_events))
    seen: set[str] = set()
    previous: datetime | None = None
    potential_cookies = 0
    potential_evaluations = 0
    for event in events:
        if event.id in seen:
            _fail(f"duplicate event id: {event.id}")
        seen.add(event.id)
        if previous is not None and event.at < previous:
            _fail("events must be ordered by at")
        previous = event.at
        potential_evaluations += potential_cookies
        if potential_evaluations > MAX_POTENTIAL_EVALUATIONS:
            _fail(f"scenario exceeds {MAX_POTENTIAL_EVALUATIONS} potential Cookie evaluations")
        if isinstance(event, SetEvent):
            potential_cookies += 1

    return Scenario(schema_version=1, name=name, events=events)
