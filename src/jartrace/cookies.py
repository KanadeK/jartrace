"""Scoped HTTP Cookie parsing and matching primitives."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Literal, TypeAlias
from urllib.parse import urlsplit

from jartrace.model import SetEvent

SameSite: TypeAlias = Literal["Strict", "Lax", "None", "Default"]

_COOKIE_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_MAX_AGE = re.compile(r"^-?\d+$")


@dataclass(frozen=True, slots=True)
class Cookie:
    """Internal Cookie state. Value is intentionally excluded from repr."""

    name: str
    value: str = field(repr=False)
    domain: str
    path: str
    host_only: bool
    secure: bool
    http_only: bool
    same_site: SameSite
    expires_at: datetime | None
    creation_time: datetime

    @property
    def key(self) -> tuple[str, str, bool, str]:
        return (self.name, self.domain, self.host_only, self.path)


@dataclass(frozen=True, slots=True)
class ParsedCookie:
    """A parsed Cookie and non-blocking standards notes."""

    cookie: Cookie
    notes: tuple[str, ...] = ()


class CookieRejected(ValueError):
    """A Set-Cookie line rejected by a scoped storage rule."""

    def __init__(self, rule_id: str, cookie_name: str, reason: str) -> None:
        super().__init__(reason)
        self.rule_id = rule_id
        self.cookie_name = cookie_name
        self.reason = reason


def canonical_host(host: str) -> str:
    """Return the lowercase ASCII form used by Cookie comparisons."""

    return host.rstrip(".").encode("idna").decode("ascii").lower()


def domain_matches(host: str, domain: str) -> bool:
    """Return whether host is domain or one of its label-boundary children."""

    host_value = canonical_host(host)
    domain_value = canonical_host(domain)
    return host_value == domain_value or host_value.endswith("." + domain_value)


def default_path(request_path: str) -> str:
    """Derive the RFC Cookie default path from a request path."""

    if not request_path.startswith("/") or request_path.count("/") <= 1:
        return "/"
    return request_path.rsplit("/", 1)[0] or "/"


def path_matches(request_path: str, cookie_path: str) -> bool:
    """Apply Cookie path matching, which is not plain string-prefix matching."""

    if request_path == cookie_path:
        return True
    if not request_path.startswith(cookie_path):
        return False
    return cookie_path.endswith("/") or request_path[len(cookie_path)] == "/"


def _valid_cookie_value(value: str) -> bool:
    return all(
        code == 0x21
        or 0x23 <= code <= 0x2B
        or 0x2D <= code <= 0x3A
        or 0x3C <= code <= 0x5B
        or 0x5D <= code <= 0x7E
        for code in map(ord, value)
    )


def _cookie_pair(text: str) -> tuple[str, str]:
    if "=" not in text:
        raise CookieRejected("JT001", "<unknown>", "Set-Cookie must start with name=value")
    name, value = (part.strip() for part in text.split("=", 1))
    if _COOKIE_NAME.fullmatch(name) is None:
        raise CookieRejected("JT001", name or "<empty>", "Cookie name is not a valid token")
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        value = value[1:-1]
    if not _valid_cookie_value(value):
        raise CookieRejected("JT001", name, "Cookie contains characters outside cookie-octet")
    return name, value


def _attributes(parts: list[str]) -> tuple[dict[str, str], set[str], list[str]]:
    valued: dict[str, str] = {}
    flags: set[str] = set()
    ignored: list[str] = []
    recognized = {"domain", "path", "max-age", "expires", "samesite"}
    recognized_flags = {"secure", "httponly"}
    for part in parts:
        if not part:
            continue
        if "=" in part:
            key, value = (item.strip() for item in part.split("=", 1))
            key = key.lower()
            if key in recognized:
                valued[key] = value
            else:
                ignored.append(key or "<empty>")
        else:
            key = part.strip().lower()
            if key in recognized_flags:
                flags.add(key)
            else:
                ignored.append(key or "<empty>")
    return valued, flags, ignored


def _expiry(attributes: dict[str, str], at: datetime, notes: list[str]) -> datetime | None:
    max_age = attributes.get("max-age")
    if max_age is not None:
        if _MAX_AGE.fullmatch(max_age) is not None:
            seconds = int(max_age)
            return at if seconds <= 0 else at + timedelta(seconds=seconds)
        notes.append("JT091 invalid Max-Age ignored")
    expires = attributes.get("expires")
    if expires is None:
        return None
    try:
        parsed = parsedate_to_datetime(expires)
    except (TypeError, ValueError):
        notes.append("JT091 invalid Expires ignored")
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def parse_set_cookie(event: SetEvent) -> ParsedCookie:
    """Parse and validate one Set-Cookie event without reporting its value."""

    parts = [part.strip() for part in event.set_cookie.split(";")]
    name, value = _cookie_pair(parts[0])
    attributes, flags, ignored = _attributes(parts[1:])
    parsed_url = urlsplit(event.url)
    assert parsed_url.hostname is not None
    request_host = canonical_host(parsed_url.hostname)
    secure = "secure" in flags
    http_only = "httponly" in flags
    explicit_path = attributes.get("path")
    request_path = parsed_url.path or "/"
    path = (
        explicit_path
        if explicit_path and explicit_path.startswith("/")
        else default_path(request_path)
    )
    raw_domain = attributes.get("domain")
    host_only = raw_domain is None
    notes = [f"JT091 ignored extension attribute: {item}" for item in ignored]
    if raw_domain is None:
        domain = request_host
    else:
        domain_text = raw_domain.lstrip(".").rstrip(".")
        if not domain_text or not domain_text.isascii():
            raise CookieRejected("JT001", name, "Domain must be a non-empty ASCII hostname")
        domain = canonical_host(domain_text)
        if not domain_matches(request_host, domain):
            raise CookieRejected("JT002", name, "Domain does not match the response host")
        notes.append("JT090 Domain cookie not checked against the Public Suffix List")

    same_site_value = attributes.get("samesite", "Default").lower()
    same_site: SameSite
    if same_site_value == "strict":
        same_site = "Strict"
    elif same_site_value == "lax":
        same_site = "Lax"
    elif same_site_value == "none":
        same_site = "None"
    else:
        same_site = "Default"
        if "samesite" in attributes:
            notes.append("JT091 unknown SameSite treated as Default")

    is_secure_origin = parsed_url.scheme == "https"
    if secure and not is_secure_origin:
        raise CookieRejected("JT003", name, "Secure Cookie cannot be set from an insecure origin")
    if same_site == "None" and not secure:
        raise CookieRejected("JT004", name, "SameSite=None requires Secure")
    if name.startswith("__Secure-") and (not secure or not is_secure_origin):
        raise CookieRejected("JT005", name, "__Secure- prefix requires Secure on an HTTPS origin")
    if name.startswith("__Host-") and (
        not secure or not is_secure_origin or not host_only or explicit_path != "/"
    ):
        raise CookieRejected(
            "JT006",
            name,
            "__Host- prefix requires HTTPS, Secure, no Domain, and explicit Path=/",
        )
    if http_only and event.source == "non-http":
        raise CookieRejected("JT007", name, "HttpOnly Cookie cannot be set by a non-HTTP API")

    return ParsedCookie(
        cookie=Cookie(
            name=name,
            value=value,
            domain=domain,
            path=path,
            host_only=host_only,
            secure=secure,
            http_only=http_only,
            same_site=same_site,
            expires_at=_expiry(attributes, event.at, notes),
            creation_time=event.at,
        ),
        notes=tuple(notes),
    )
