"""Scan orchestration: run collectors concurrently, merge findings, compute the summary, persist."""

from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from collections.abc import Callable

import httpx

from .collectors import CollectorResult, default_collectors
from .collectors.base import Collector, redact, safe_error
from .config import Settings
from .db import Database, Finding
from .validators import Target, resolve_public_ips

CollectorsFactory = Callable[[httpx.AsyncClient, Settings], list[Collector]]
METRIC_TYPES = {"subdomain": "subdomains", "certificate": "certificates", "host": "hosts",
                "port": "ports", "vuln": "vulns", "email": "emails"}


def merge_findings(results: list[CollectorResult]) -> list[Finding]:
    """De-duplicate by (type, value); remember which sources reported each item."""
    merged: dict[tuple[str, str], Finding] = {}
    sources: dict[tuple[str, str], set[str]] = defaultdict(set)
    for res in results:
        for f in res.findings:
            key = (f.type, f.value)
            sources[key].add(f.source)
            if key not in merged:
                merged[key] = Finding(f.source, f.type, f.value, dict(f.data))
            else:  # fill gaps from later sources, never overwrite existing values
                for k, v in f.data.items():
                    if merged[key].data.get(k) in (None, "", [], {}):
                        merged[key].data[k] = v
    for key, f in merged.items():
        f.data["sources"] = sorted(sources[key])
    return list(merged.values())


class ScanService:
    def __init__(self, db: Database, settings: Settings, collectors_factory: CollectorsFactory | None = None):
        self.db = db
        self.settings = settings
        self.collectors_factory = collectors_factory or default_collectors
        self._sem: asyncio.Semaphore | None = None
        self._tasks: set[asyncio.Task] = set()

    # ------------------------------------------------------------- scheduling
    def submit(self, scan_id: int, target: Target) -> asyncio.Task:
        task = asyncio.create_task(self.run(scan_id, target))
        self._tasks.add(task)  # keep a strong reference until finished
        task.add_done_callback(self._tasks.discard)
        return task

    async def wait_idle(self) -> None:
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    # ------------------------------------------------------------------- run
    async def run(self, scan_id: int, target: Target) -> None:
        if self._sem is None:
            self._sem = asyncio.Semaphore(self.settings.max_concurrent_scans)
        async with self._sem:
            try:
                await self._run(scan_id, target)
            except Exception as exc:  # noqa: BLE001 - a scan must always end in a terminal state
                self.db.update_scan(scan_id, status="failed", error=redact(safe_error(exc), self.settings.secrets),
                                    finished=True)

    async def _one(self, collector: Collector, target: Target) -> CollectorResult:
        try:
            res = await asyncio.wait_for(collector.collect(target), timeout=self.settings.collector_timeout)
            # never let an API key reach the database or the UI, even via a collector's own error text
            res.error = redact(res.error, self.settings.secrets) if res.error else None
            res.note = redact(res.note, self.settings.secrets) if res.note else None
            return res
        except asyncio.TimeoutError:
            return CollectorResult(collector.name, error="collector timed out")
        except Exception as exc:  # noqa: BLE001
            return CollectorResult(collector.name, error=redact(safe_error(exc), self.settings.secrets))

    async def _run(self, scan_id: int, target: Target) -> None:
        self.db.update_scan(scan_id, status="running")
        headers = {"User-Agent": self.settings.user_agent, "Accept": "application/json"}
        async with httpx.AsyncClient(timeout=self.settings.http_timeout, headers=headers,
                                     follow_redirects=True) as client:
            if target.kind == "domain":
                target.ips = await resolve_public_ips(target.value)
            collectors = self.collectors_factory(client, self.settings)
            results = await asyncio.gather(*(self._one(c, target) for c in collectors))

        findings = merge_findings(results)
        self.db.add_findings(scan_id, findings)

        summary = self._summarize(scan_id, target, findings, results)
        ran = [r for r in results if not r.skipped]
        all_failed = bool(ran) and all(r.error for r in ran)
        if all_failed or not ran:
            msg = "; ".join(f"{r.source}: {r.error}" for r in ran if r.error) or "no collectors ran"
            self.db.update_scan(scan_id, status="failed", summary=summary,
                                error=redact(msg, self.settings.secrets), finished=True)
        else:
            self.db.update_scan(scan_id, status="completed", summary=summary, finished=True)

    def _summarize(self, scan_id: int, target: Target, findings: list[Finding],
                   results: list[CollectorResult]) -> dict:
        counts = Counter(f.type for f in findings)
        summary: dict = {METRIC_TYPES[t]: counts.get(t, 0) for t in METRIC_TYPES}
        summary["unique_ports"] = len({f.data.get("port") for f in findings if f.type == "port"})
        summary["resolved_ips"] = target.ips
        for r in results:
            if "certificates_total" in r.meta:
                summary["certificates_total"] = r.meta["certificates_total"]

        prev = self.db.previous_completed_scan(target.value, scan_id)
        current_subs = {f.value for f in findings if f.type == "subdomain"}
        if prev:
            old = {f["value"] for f in self.db.get_findings(prev["id"], "subdomain")}
            new = sorted(current_subs - old)
            summary["new_subdomains"] = new[:100]
            summary["new_subdomain_count"] = len(new)
            summary["removed_subdomain_count"] = len(old - current_subs)
        else:
            summary["new_subdomains"], summary["new_subdomain_count"] = [], 0
        summary["first_scan"] = prev is None

        summary["sources"] = {
            r.source: {"ok": r.error is None and not r.skipped, "skipped": r.skipped, "error": r.error,
                       "note": r.note, "count": len(r.findings)}
            for r in results
        }
        return summary
