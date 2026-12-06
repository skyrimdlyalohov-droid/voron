"""Read-mostly REST API over the SQLite metadata store."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel

from ..config import Settings
from ..detection.yara_scanner import YaraScanner
from ..errors import FragmentError, PlatformError, Sha256MismatchError
from ..metrics import FINDINGS_STORED, OUTBOX_PENDING
from ..models import ArtifactEvent, Finding, Severity
from ..pipeline.analyzer import AnalyzerService
from ..pipeline.stix import findings_to_stix_bundle
from ..storage.sqlite_store import SQLiteStore

log = logging.getLogger(__name__)


class FindingList(BaseModel):
    items: list[Finding]
    total: int
    limit: int
    offset: int


class AnalyzeResponse(BaseModel):
    created: bool
    origin: str
    duration_seconds: float
    finding: Finding | None = None


def create_app(
    settings: Settings | None = None,
    store: SQLiteStore | None = None,
    scanner: YaraScanner | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.ensure_dirs()
    store = store or SQLiteStore(settings.database_path)
    scanner = scanner or YaraScanner(settings.rules_dir)
    service = AnalyzerService(settings, store, scanner)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        store.migrate()
        log.info("api_started", extra={"database": str(store.path)})
        yield

    app = FastAPI(
        title="Voron",
        version="0.1.0",
        description=(
            "Metadata-only defensive leak intelligence. Findings contain masked "
            "evidence (max 5 lines), YARA rule metadata and SHA-256 fingerprints. "
            "No stolen dumps or raw PII are stored."
        ),
        lifespan=lifespan,
        openapi_tags=[
            {"name": "ops", "description": "Health and metrics"},
            {"name": "findings", "description": "Stored findings"},
            {"name": "analysis", "description": "Synchronous analyzer (demo/support)"},
            {"name": "export", "description": "STIX 2.1 export"},
        ],
    )
    app.state.settings = settings
    app.state.store = store
    app.state.service = service

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", tags=["ops"])
    def readyz() -> Response:
        try:
            store.stats()
        except Exception as exc:  # noqa: BLE001 - readiness must not crash
            return JSONResponse(
                status_code=503, content={"status": "not-ready", "error": str(exc)[:200]}
            )
        return JSONResponse(content={"status": "ready"})

    @app.get("/metrics", include_in_schema=False)
    def metrics() -> Response:
        # Reflect the shared SQLite state in this process's gauges so a scrape
        # of the API is as useful as a scrape of the analyzer.
        try:
            stats = store.stats()
            FINDINGS_STORED.set(stats["findings"])
            OUTBOX_PENDING.set(stats["outbox_pending"])
        except Exception:  # noqa: BLE001 - metrics must never break the scrape
            log.warning("api_metrics_stats_failed")
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/v1/findings", response_model=FindingList, tags=["findings"])
    def list_findings(
        severity: Annotated[Severity | None, Query()] = None,
        q: Annotated[str | None, Query(max_length=200)] = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> FindingList:
        items, total = store.list_findings(
            severity=severity.value if severity else None,
            query=q,
            limit=limit,
            offset=offset,
        )
        return FindingList(items=items, total=total, limit=limit, offset=offset)

    @app.get("/v1/findings/{finding_id}", response_model=Finding, tags=["findings"])
    def get_finding(finding_id: str) -> Finding:
        finding = store.get_finding(finding_id)
        if finding is None:
            raise HTTPException(status_code=404, detail="finding not found")
        return finding

    @app.get("/v1/stats", tags=["findings"])
    def stats() -> dict[str, Any]:
        return store.stats()

    @app.post("/v1/analyze", response_model=AnalyzeResponse, tags=["analysis"])
    def analyze(event: ArtifactEvent) -> AnalyzeResponse:
        try:
            result = service.process_event(event)
        except (FragmentError, Sha256MismatchError, PlatformError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return AnalyzeResponse(
            created=result.created,
            origin=result.origin,
            duration_seconds=round(result.duration_seconds, 4),
            finding=result.finding,
        )

    @app.get("/v1/stix/bundle", tags=["export"])
    def stix_bundle(
        limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
    ) -> dict[str, Any]:
        findings, _ = store.list_findings(limit=limit)
        return findings_to_stix_bundle(findings)

    return app
