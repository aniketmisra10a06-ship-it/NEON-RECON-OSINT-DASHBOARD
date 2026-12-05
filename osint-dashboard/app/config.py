"""Runtime configuration, read from environment variables (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    db_path: str = "data/osint.db"
    shodan_api_key: str | None = None
    hunter_api_key: str | None = None
    http_timeout: float = 20.0  # per HTTP request
    collector_timeout: float = 90.0  # per collector (all retries included)
    user_agent: str = "neon-recon/0.1 (+passive-osint; https://github.com/YOUR-USERNAME/neon-recon)"
    # Fetch /.well-known/security.txt directly from the *target's own* web server.
    # Off by default so a scan only talks to third-party public data sources.
    contact_target_directly: bool = False
    rate_limit_per_minute: int = 10  # new scans per client IP per minute
    max_concurrent_scans: int = 2
    max_certificates_stored: int = 500
    retry_delay: float = 1.5  # seconds between retries on flaky sources (crt.sh)

    @property
    def secrets(self) -> list[str]:
        return [s for s in (self.shodan_api_key, self.hunter_api_key) if s]


def load_settings() -> Settings:
    return Settings(
        db_path=os.environ.get("OSINT_DB_PATH", "data/osint.db"),
        shodan_api_key=os.environ.get("SHODAN_API_KEY") or None,
        hunter_api_key=os.environ.get("HUNTER_API_KEY") or None,
        http_timeout=_float("OSINT_HTTP_TIMEOUT", 20.0),
        collector_timeout=_float("OSINT_COLLECTOR_TIMEOUT", 90.0),
        contact_target_directly=_bool("OSINT_CONTACT_TARGET_DIRECTLY", False),
        rate_limit_per_minute=_int("OSINT_RATE_LIMIT_PER_MINUTE", 10),
        max_concurrent_scans=max(1, _int("OSINT_MAX_CONCURRENT_SCANS", 2)),
    )

