"""FastAPI application — serves the web UI and /api/scan endpoints."""

from __future__ import annotations

import time
import asyncio
import logging
import httpx
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from scanner.heuristics import HeuristicAnalyzer
from scanner.network import NetworkInspector
from scanner.apis import ThreatAPIs
from scanner.scorer import Scorer
from scanner.schemas import ScanRequest, BatchScanRequest, ScanResult

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("scanner")

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------

app = FastAPI(title="Malicious URL Scanner", version="1.0.0")

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# ---------------------------------------------------------------------------
# Shared HTTP client — reused across all requests for connection pooling
# ---------------------------------------------------------------------------

_shared_http_client = httpx.AsyncClient(
    timeout=httpx.Timeout(5.0),
    headers={"User-Agent": "MaliciousURLScanner/1.0"},
)

# ---------------------------------------------------------------------------
# Engine instances (reused across requests)
# ---------------------------------------------------------------------------

heuristic_analyzer = HeuristicAnalyzer()
network_inspector = NetworkInspector(client=_shared_http_client)
threat_apis = ThreatAPIs(client=_shared_http_client)
scorer = Scorer()

# Semaphore to limit batch concurrency to 5 simultaneous scans
BATCH_SEMAPHORE = asyncio.Semaphore(5)


@app.on_event("shutdown")
async def shutdown() -> None:
    await _shared_http_client.aclose()


# ---------------------------------------------------------------------------
# Exception handler
# ---------------------------------------------------------------------------


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error("Unhandled exception: %s", exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": "internal_error", "detail": str(exc)},
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "version": "1.0.0"}


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    """Serve the main web UI."""
    return templates.TemplateResponse(
        request=request, name="index.html"
    )


@app.post("/api/scan", response_model=ScanResult)
async def scan_url(req: ScanRequest) -> ScanResult:
    """Scan a single URL and return the full risk assessment."""
    return await _scan_single(req.url)


@app.post("/api/scan/batch", response_model=list[ScanResult])
async def scan_batch(req: BatchScanRequest) -> list[ScanResult]:
    """Scan up to 100 URLs with maximum 5 concurrent scans."""

    async def limited_scan(raw_url: str) -> ScanResult:
        async with BATCH_SEMAPHORE:
            try:
                return await _scan_single(raw_url)
            except Exception as exc:
                logger.warning("Batch scan failed for URL: %s", exc)
                return ScanResult(
                    url=raw_url,
                    normalized_url=raw_url,
                    final_score=0.0,
                    risk_level="Low",
                    summary=f"Scan failed: {str(exc)}",
                    components=[],
                    scan_duration_ms=0.0,
                )

    tasks = [limited_scan(url) for url in req.urls]
    results = await asyncio.gather(*tasks)
    return list(results)


# ---------------------------------------------------------------------------
# Scan orchestration
# ---------------------------------------------------------------------------


async def _scan_single(raw_url: str) -> ScanResult:
    """Orchestrate a full scan for one URL — all components run concurrently."""
    url = raw_url.strip()
    normalized = _normalize_url(url)
    start = time.perf_counter()

    heur_task = asyncio.to_thread(heuristic_analyzer.analyze, url)
    net_task = network_inspector.inspect(url)
    vt_task = threat_apis.query_virustotal(url)
    us_task = threat_apis.query_urlscan(url)

    heur_result, net_result, vt_result, us_result = await asyncio.gather(
        heur_task, net_task, vt_task, us_task,
    )

    elapsed_ms = (time.perf_counter() - start) * 1000.0

    return scorer.compute(
        url=raw_url,
        normalized_url=normalized,
        heuristic_score=heur_result.score,
        heuristic_details=heur_result.details,
        network_score=net_result.score,
        network_details=net_result.details,
        vt_score=vt_result.score if vt_result else None,
        vt_details=vt_result.details if vt_result else None,
        us_score=us_result.score if us_result else None,
        us_details=us_result.details if us_result else None,
        scan_duration_ms=elapsed_ms,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _normalize_url(url: str) -> str:
    """Normalize a URL for display — add scheme if missing, lowercase host."""
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not host:
        return url
    port_part = ""
    if parsed.port and not (
        (parsed.scheme == "https" and parsed.port == 443)
        or (parsed.scheme == "http" and parsed.port == 80)
    ):
        port_part = f":{parsed.port}"
    path_part = parsed.path or "/"
    query_part = f"?{parsed.query}" if parsed.query else ""
    fragment_part = f"#{parsed.fragment}" if parsed.fragment else ""
    return f"{parsed.scheme}://{host}{port_part}{path_part}{query_part}{fragment_part}"
