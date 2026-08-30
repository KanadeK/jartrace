"""Immutable records shared by the JarTrace parser and engine."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal, TypeAlias

Source: TypeAlias = Literal["http", "non-http"]
SetExpectation: TypeAlias = Literal["stored", "replaced", "deleted", "rejected"]
SameSiteContext: TypeAlias = Literal[
    "same-site",
    "cross-site-top-level",
    "cross-site-subresource",
]


@dataclass(frozen=True, slots=True)
class SetEvent:
    """One synthetic Set-Cookie response event."""

    id: str
    at: datetime
    url: str
    set_cookie: str
    source: Source
    expect: SetExpectation | None


@dataclass(frozen=True, slots=True)
class RequestEvent:
    """One synthetic Cookie retrieval event."""

    id: str
    at: datetime
    url: str
    method: str
    source: Source
    same_site_context: SameSiteContext
    expect_sent: tuple[str, ...] | None


Event: TypeAlias = SetEvent | RequestEvent


@dataclass(frozen=True, slots=True)
class Scenario:
    """A validated, chronologically ordered JarTrace input."""

    schema_version: int
    name: str
    events: tuple[Event, ...]


DecisionOutcome: TypeAlias = Literal[
    "stored",
    "replaced",
    "deleted",
    "rejected",
    "sent",
    "blocked",
    "expired",
]
EventActual: TypeAlias = str | tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Decision:
    """One value-redacted reason attached to an event."""

    cookie_name: str
    outcome: DecisionOutcome
    rule_id: str
    reason: str
    domain: str | None = None
    path: str | None = None


@dataclass(frozen=True, slots=True)
class EventResult:
    """Observed outcome for one scenario event."""

    id: str
    at: datetime
    type: Literal["set", "request"]
    expected: EventActual | None
    actual: EventActual
    matched: bool | None
    decisions: tuple[Decision, ...]
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TraceResult:
    """Complete value-redacted result of a JarTrace scenario."""

    schema_version: int
    scenario_name: str
    events: tuple[EventResult, ...]
    mismatch_count: int
    notes: tuple[str, ...] = ()

    @property
    def passed(self) -> bool:
        return self.mismatch_count == 0

