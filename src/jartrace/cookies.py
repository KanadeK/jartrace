"""Scoped HTTP Cookie parsing and matching primitives."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from ipaddress import ip_address
from typing import Literal, TypeAlias
from urllib.parse import urlsplit

from jartrace.model import SetEvent

SameSite: TypeAlias = Literal["Strict", "Lax", "None", "Default"]

_COOKIE_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_MAX_AGE = re.compile(r"^-?\d+$")
_COOKIE_AGE_LIMIT = timedelta(days=400)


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
    if host_value == domain_value:
        return True
    try:
        ip_address(host_value)
    except ValueError:
        return host_value.endswith("." + domain_value)
    return False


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
    if len(name) + len(value) > 4096:
        raise CookieRejected("JT001", name, "Cookie name and value exceed 4096 octets")
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        value = value[1:-1]
    if not _valid_cookie_value(value):
        raise CookieRejected("JT001", name, "Cookie contains characters outside cookie-octet")
    return name, value


def _attributes(parts: list[str]) -> tuple[dict[str, str], set[str], list[str]]:
    valued: dict[str, str] = {}
    flags: set[str] = set()
    notes: list[str] = []
    recognized = {"domain", "path", "max-age", "expires", "samesite"}
    recognized_flags = {"secure", "httponly"}
    for part in parts:
        if not part:
            continue
        if "=" in part:
            key, value = (item.strip() for item in part.split("=", 1))
            key = key.lower()
            if len(value) > 1024:
                notes.append(f"JT091 oversized attribute ignored: {key or '<empty>'}")
            elif key in recognized:
                valued[key] = value
            elif key in recognized_flags:
                flags.add(key)
            else:
                notes.append(f"JT091 ignored extension attribute: {key or '<empty>'}")
        else:
            key = part.strip().lower()
            if key in recognized_flags:
                flags.add(key)
            else:
                notes.append(f"JT091 ignored extension attribute: {key or '<empty>'}")
    return valued, flags, notes


def _expiry(attributes: dict[str, str], at: datetime, notes: list[str]) -> datetime | None:
    try:
        age_limit = at + _COOKIE_AGE_LIMIT
    except OverflowError:
        age_limit = datetime.max.replace(tzinfo=UTC)
    max_age = attributes.get("max-age")
    if max_age is not None:
        if _MAX_AGE.fullmatch(max_age) is not None:
            digits = max_age.removeprefix("-").lstrip("0") or "0"
            if len(digits) > 18:
                if max_age.startswith("-"):
                    return at
                notes.append("JT091 expiry limited to 400 days")
                return age_limit
            normalized = ("-" if max_age.startswith("-") else "") + digits
            seconds = int(normalized)
            if seconds <= 0:
                return at
            try:
                expiry = at + timedelta(seconds=seconds)
            except OverflowError:
                expiry = datetime.max.replace(tzinfo=UTC)
            if expiry > age_limit:
                notes.append("JT091 expiry limited to 400 days")
                return age_limit
            return expiry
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
    expiry = parsed.astimezone(UTC)
    if expiry > age_limit:
        notes.append("JT091 expiry limited to 400 days")
        return age_limit
    return expiry


def parse_set_cookie(event: SetEvent) -> ParsedCookie:
    """Parse and validate one Set-Cookie event without reporting its value."""

    if any(
        code <= 0x08 or 0x0A <= code <= 0x1F or code == 0x7F for code in map(ord, event.set_cookie)
    ):
        raise CookieRejected("JT001", "<unknown>", "Set-Cookie contains control characters")
    parts = [part.strip() for part in event.set_cookie.split(";")]
    name, value = _cookie_pair(parts[0])
    attributes, flags, attribute_notes = _attributes(parts[1:])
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
    notes = list(attribute_notes)
    if raw_domain is None:
        domain = request_host
    else:
        domain_text = raw_domain.removeprefix(".")
        if not domain_text or not domain_text.isascii():
            raise CookieRejected("JT001", name, "Domain must be a non-empty ASCII hostname")
        if domain_text.startswith(".") or domain_text.endswith("."):
            raise CookieRejected("JT002", name, "Domain does not match the response host")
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
    folded_name = name.lower()
    if folded_name.startswith("__secure-") and (not secure or not is_secure_origin):
        raise CookieRejected("JT005", name, "__Secure- prefix requires Secure on an HTTPS origin")
    if folded_name.startswith("__host-") and (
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
