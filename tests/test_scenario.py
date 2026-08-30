from __future__ import annotations

import json
from pathlib import Path

import pytest

from jartrace.model import RequestEvent, SetEvent
from jartrace.scenario import ScenarioError, load_scenario


def write_scenario(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def minimal_scenario() -> dict[str, object]:
    return {
        "schema_version": 1,
        "name": "redirect login",
        "events": [
            {
                "id": "set-session",
                "at": "2026-01-01T00:00:00Z",
                "type": "set",
                "url": "https://app.example.test/login/callback",
                "set_cookie": "__Host-session=synthetic-value; Path=/; Secure; HttpOnly",
                "source": "http",
                "expect": "stored",
            },
            {
                "id": "load-home",
                "at": "2026-01-01T00:00:01Z",
                "type": "request",
                "url": "https://app.example.test/home",
                "method": "GET",
                "source": "http",
                "same_site_context": "same-site",
                "expect_sent": ["__Host-session"],
            },
        ],
    }


def test_loads_versioned_ordered_scenario(tmp_path: Path) -> None:
    scenario = load_scenario(write_scenario(tmp_path / "scenario.json", minimal_scenario()))

    assert scenario.name == "redirect login"
    assert scenario.schema_version == 1
    assert len(scenario.events) == 2
    assert isinstance(scenario.events[0], SetEvent)
    assert isinstance(scenario.events[1], RequestEvent)
    assert scenario.events[1].expect_sent == ("__Host-session",)


def test_expect_sent_can_name_same_name_cookies_in_wire_order(tmp_path: Path) -> None:
    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    events[1]["expect_sent"] = ["sid", "sid"]

    scenario = load_scenario(write_scenario(tmp_path / "scenario.json", data))

    assert isinstance(scenario.events[1], RequestEvent)
    assert scenario.events[1].expect_sent == ("sid", "sid")


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda data: data.update(schema_version=2), "schema_version must be 1"),
        (lambda data: data.update(extra=True), "unknown key: extra"),
        (lambda data: data.update(name=""), "name must be a non-empty string"),
        (lambda data: data.update(events=[]), "events must contain at least one event"),
    ],
)
def test_rejects_invalid_top_level_shape(
    tmp_path: Path,
    mutation: object,
    message: str,
) -> None:
    data = minimal_scenario()
    assert callable(mutation)
    mutation(data)

    with pytest.raises(ScenarioError, match=message):
        load_scenario(write_scenario(tmp_path / "scenario.json", data))


def test_rejects_duplicate_event_ids(tmp_path: Path) -> None:
    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    events[1]["id"] = "set-session"

    with pytest.raises(ScenarioError, match="duplicate event id: set-session"):
        load_scenario(write_scenario(tmp_path / "scenario.json", data))


def test_rejects_non_chronological_events(tmp_path: Path) -> None:
    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    events[1]["at"] = "2025-12-31T23:59:59Z"

    with pytest.raises(ScenarioError, match="events must be ordered by at"):
        load_scenario(write_scenario(tmp_path / "scenario.json", data))


def test_rejects_non_utc_timestamp(tmp_path: Path) -> None:
    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    events[0]["at"] = "2026-01-01T00:00:00+01:00"

    with pytest.raises(ScenarioError, match="at must be an ISO-8601 UTC timestamp ending in Z"):
        load_scenario(write_scenario(tmp_path / "scenario.json", data))


def test_rejects_unsupported_url_scheme(tmp_path: Path) -> None:
    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    events[0]["url"] = "file:///tmp/cookie"

    with pytest.raises(ScenarioError, match="url must use http or https and include a host"):
        load_scenario(write_scenario(tmp_path / "scenario.json", data))


def test_rejects_unknown_event_key(tmp_path: Path) -> None:
    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    events[0]["cookie_value"] = "do-not-guess"

    with pytest.raises(ScenarioError, match="event set-session has unknown key: cookie_value"):
        load_scenario(write_scenario(tmp_path / "scenario.json", data))


def test_rejects_oversized_input_before_parsing(tmp_path: Path) -> None:
    path = tmp_path / "scenario.json"
    path.write_bytes(b" " * (2 * 1024 * 1024 + 1))

    with pytest.raises(ScenarioError, match="scenario exceeds 2097152 bytes"):
        load_scenario(path)


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ('{"schema_version":1,"schema_version":1}', "duplicate JSON key"),
        ("[]", "scenario must be a JSON object"),
    ],
)
def test_rejects_duplicate_keys_and_non_object_root(
    tmp_path: Path,
    raw: str,
    message: str,
) -> None:
    path = tmp_path / "scenario.json"
    path.write_text(raw, encoding="utf-8")

    with pytest.raises(ScenarioError, match=message):
        load_scenario(path)


def test_rejects_missing_event_field_and_invalid_method(tmp_path: Path) -> None:
    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    del events[0]["source"]

    with pytest.raises(ScenarioError, match="missing required key: source"):
        load_scenario(write_scenario(tmp_path / "missing.json", data))

    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    events[1]["method"] = "get"

    with pytest.raises(ScenarioError, match="method must contain uppercase ASCII letters"):
        load_scenario(write_scenario(tmp_path / "method.json", data))


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("https://user:password@app.example.test/", "url must not include credentials"),
        ("https://app.example.test:bad/", "url must use http or https"),
    ],
)
def test_rejects_credentialed_or_invalid_port_url(
    tmp_path: Path,
    url: str,
    message: str,
) -> None:
    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    events[0]["url"] = url

    with pytest.raises(ScenarioError, match=message):
        load_scenario(write_scenario(tmp_path / "url.json", data))


@pytest.mark.parametrize(
    "url",
    [
        "https://bad host.example/",
        "https://bad_host.example/",
        "https://-bad.example/",
        "https://bad..example/",
        "https://\ud800.example/",
    ],
)
def test_rejects_invalid_url_hostnames(tmp_path: Path, url: str) -> None:
    data = minimal_scenario()
    events = data["events"]
    assert isinstance(events, list)
    events[0]["url"] = url

    with pytest.raises(ScenarioError, match="url host must be a valid hostname or IP address"):
        load_scenario(write_scenario(tmp_path / "url-host.json", data))


def test_rejects_scenario_with_unbounded_potential_decision_expansion(
    tmp_path: Path,
) -> None:
    events: list[dict[str, object]] = []
    for index in range(1001):
        events.append(
            {
                "id": f"set-{index}",
                "at": "2026-01-01T00:00:00Z",
                "type": "set",
                "url": "https://app.example.test/",
                "set_cookie": f"cookie-{index}=synthetic",
                "source": "http",
            }
        )
    for index in range(100):
        events.append(
            {
                "id": f"request-{index}",
                "at": "2026-01-01T00:00:01Z",
                "type": "request",
                "url": "https://app.example.test/",
                "method": "GET",
                "source": "http",
                "same_site_context": "same-site",
            }
        )
    data = {"schema_version": 1, "name": "too wide", "events": events}

    with pytest.raises(ScenarioError, match="potential Cookie evaluations"):
        load_scenario(write_scenario(tmp_path / "wide.json", data))
