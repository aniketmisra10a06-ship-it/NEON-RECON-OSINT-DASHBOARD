"""Passive OSINT collectors."""

from __future__ import annotations

import httpx

from ..config import Settings
from .base import Collector, CollectorResult
from .crtsh import CrtShCollector
from .emails import HunterCollector, SecurityTxtCollector
from .shodan import ShodanCollector
from .whois_rdap import WhoisCollector


def default_collectors(client: httpx.AsyncClient, settings: Settings) -> list[Collector]:
    return [
        CrtShCollector(client, settings),
        ShodanCollector(client, settings),
        WhoisCollector(client, settings),
        HunterCollector(client, settings),
        SecurityTxtCollector(client, settings),
    ]


__all__ = ["Collector", "CollectorResult", "default_collectors"]
