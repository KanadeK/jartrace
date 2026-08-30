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

