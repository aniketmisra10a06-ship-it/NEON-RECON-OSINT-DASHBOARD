"""Shared types and helpers for collectors."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from ..db import Finding
from ..validators import Target

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}")
ROLE_LOCALPARTS = {
    "info", "admin", "administrator", "contact", "support", "sales", "security", "abuse", "postmaster",
    "webmaster", "hostmaster", "noc", "billing", "hello", "office", "help", "privacy", "legal", "hr", "press",
}


@dataclass
class CollectorResult:
    source: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    skipped: bool = False
    note: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)


class Collector(Protocol):
    name: str

    async def collect(self, target: Target) -> CollectorResult: ...


def extract_emails(text: str) -> set[str]:
    return {m.lower().strip(".") for m in EMAIL_RE.findall(text or "")}


def email_finding(email: str, source: str, target_domain: str | None = None, **extra: Any) -> Finding:
    local, _, domain = email.partition("@")
    data = {
        "role_based": local.split("+")[0] in ROLE_LOCALPARTS,
        "on_target_domain": bool(target_domain) and (domain == target_domain or domain.endswith("." + target_domain)),
        **extra,
    }
    return Finding(source=source, type="email", value=email, data=data)


def safe_error(exc: BaseException) -> str:
    """Error text that is safe to store/show: never includes URLs (which may embed API keys)."""
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code} from {exc.request.url.host}"
    if isinstance(exc, httpx.TimeoutException):
        return "request timed out"
    if isinstance(exc, httpx.HTTPError):
        return f"network error ({type(exc).__name__})"
    return f"{type(exc).__name__}: {exc}"


def redact(text: str, secrets: list[str]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    return text
