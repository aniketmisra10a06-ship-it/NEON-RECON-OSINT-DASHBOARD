"""FastAPI application: REST API + static dashboard."""

from __future__ import annotations

import csv
import io
import json
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .charts import scan_charts, trend_series
from .config import Settings, load_settings
from .db import Database
from .service import CollectorsFactory, ScanService
from .validators import InvalidTarget, parse_target

STATIC_DIR = Path(__file__).parent / "static"
FINDING_TYPES = {"subdomain", "certificate", "host", "port", "vuln", "email", "whois"}

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


class ScanRequest(BaseModel):
    target: str = Field(min_length=3, max_length=300, description="Domain name or public IP address")


class RateLimiter:
    """Tiny in-memory sliding-window limiter (per client IP) to protect third-party API quotas."""

    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self.hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> bool:
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= self.per_minute:
            return False
        q.append(now)
        return True


def create_app(settings: Settings | None = None, collectors_factory: CollectorsFactory | None = None) -> FastAPI:
    settings = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        await app.state.service.wait_idle()
        app.state.db.close()

    app = FastAPI(title="NEON//RECON", version=__version__, lifespan=lifespan,
                  description="Passive OSINT dashboard – crt.sh, Shodan, RDAP/WHOIS and e-mail discovery.")
    db = Database(settings.db_path)
    app.state.db = db
    app.state.settings = settings
    app.state.service = ScanService(db, settings, collectors_factory)
    limiter = RateLimiter(settings.rate_limit_per_minute)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    def scan_or_404(scan_id: int) -> dict:
        scan = db.get_scan(scan_id)
        if not scan:
            raise HTTPException(404, "scan not found")
        return scan

    # ------------------------------------------------------------------ meta
    @app.get("/api/health")
    async def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/config")
    async def config():
        return {
            "version": __version__,
            "shodan_api_key": bool(settings.shodan_api_key),
            "hunter_api_key": bool(settings.hunter_api_key),
            "contact_target_directly": settings.contact_target_directly,
        }

    @app.get("/api/stats")
    async def stats():
        return db.stats()

    # ----------------------------------------------------------------- scans
    @app.post("/api/scans", status_code=202)
    async def create_scan(body: ScanRequest, request: Request):
        client_ip = request.client.host if request.client else "unknown"
        if not limiter.check(client_ip):
            raise HTTPException(429, "Too many scans – slow down.")
        try:
            target = parse_target(body.target)
        except InvalidTarget as exc:
            raise HTTPException(422, str(exc)) from exc
        scan_id = db.create_scan(target.value, target.kind)
        app.state.service.submit(scan_id, target)
        return db.get_scan(scan_id)

    @app.get("/api/scans")
    async def list_scans(target: str | None = None, limit: int = Query(50, ge=1, le=500)):
        return db.list_scans(target=target, limit=limit)

    @app.get("/api/scans/{scan_id}")
    async def get_scan(scan_id: int):
        return scan_or_404(scan_id)

    @app.delete("/api/scans/{scan_id}", status_code=204)
    async def delete_scan(scan_id: int):
        if not db.delete_scan(scan_id):
            raise HTTPException(404, "scan not found")
        return Response(status_code=204)

    @app.get("/api/scans/{scan_id}/findings")
    async def findings(scan_id: int, type: str | None = None):
        scan_or_404(scan_id)
        if type and type not in FINDING_TYPES:
            raise HTTPException(422, f"type must be one of {sorted(FINDING_TYPES)}")
        return db.get_findings(scan_id, type)

    @app.get("/api/scans/{scan_id}/charts")
    async def charts(scan_id: int):
        scan_or_404(scan_id)
        return scan_charts(db.get_findings(scan_id))

    @app.get("/api/scans/{scan_id}/export")
    async def export(scan_id: int, format: str = Query("json", pattern="^(json|csv)$")):
        scan = scan_or_404(scan_id)
        items = db.get_findings(scan_id)
        name = f"osint-{scan['target']}-{scan_id}.{format}"
        headers = {"Content-Disposition": f'attachment; filename="{name}"'}
        if format == "json":
            return JSONResponse({"scan": scan, "findings": items}, headers=headers)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["type", "source", "value", "data"])
        for f in items:
            # prefix cells that a spreadsheet could interpret as formulas (CSV injection)
            safe = lambda s: ("'" + s) if s[:1] in "=+-@\t\r" else s  # noqa: E731
            w.writerow([f["type"], f["source"], safe(f["value"]), safe(json.dumps(f["data"]))])
        return Response(buf.getvalue(), media_type="text/csv", headers=headers)

    # --------------------------------------------------------------- targets
    @app.get("/api/targets")
    async def targets():
        return db.list_targets()

    @app.get("/api/targets/{target}/trends")
    async def trends(target: str, limit: int = Query(60, ge=1, le=200)):
        return trend_series(db.trend(target.lower(), limit))

    # ---------------------------------------------------------------- static
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    async def index():
        return FileResponse(STATIC_DIR / "index.html")

    return app

