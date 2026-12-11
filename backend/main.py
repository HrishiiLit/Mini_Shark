"""FastAPI application entry point for Mini-Shark.

Runs both the REST/WebSocket API (port 8001) and the background E3 TCP telemetry
ingestion server (port 9000).
"""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pathlib import Path

from .api.routes import (
    flush_pending_correlations,
    get_engine,
    get_hub,
    router,
)

logger = logging.getLogger(__name__)

E3_HOST = os.environ.get("MINISHARK_TELEMETRY_HOST", "0.0.0.0")
E3_PORT = int(os.environ.get("MINISHARK_TELEMETRY_PORT", "9000"))
_STATIC_DASHBOARD = Path(__file__).resolve().parent / "static" / "index.html"
_FLUSH_INTERVAL_S = 1.0


async def _periodic_flush() -> None:
    """Write buffered correlation records at least once per second."""
    while True:
        await asyncio.sleep(_FLUSH_INTERVAL_S)
        try:
            await asyncio.to_thread(flush_pending_correlations)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Correlation flush error: %s", exc)


# Lifespan context to run E3 server alongside FastAPI

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Start the E3 TCP hub (port 9000) and its background timers."""
    hub = get_hub()
    tasks = [
        asyncio.create_task(hub.start_server(host=E3_HOST, port=E3_PORT),
                            name="e3-tcp-server"),
        # Expire overdue observations even when probes go quiet, so drops
        # are reported within ~timeout instead of on the next packet.
        asyncio.create_task(hub.run_expiry_loop(0.1), name="e3-expiry"),
        asyncio.create_task(_periodic_flush(), name="e3-flush"),
    ]
    def _report_hub_failure(task: asyncio.Task) -> None:
        if not task.cancelled() and task.exception() is not None:
            # e.g. "address already in use" because an old instance still holds :9000
            logger.error("E3 telemetry hub on %s:%d FAILED: %s — probes cannot connect",
                         E3_HOST, E3_PORT, task.exception())

    tasks[0].add_done_callback(_report_hub_failure)
    logger.info("E3 telemetry ingestion server started on %s:%d", E3_HOST, E3_PORT)

    yield

    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)

    # Report everything still in flight, then persist the final partial batch.
    try:
        hub.flush_all()
        written = flush_pending_correlations()
        if written:
            logger.info("Persisted %d correlation records at shutdown", written)
        get_engine().diagnose(
            list(reversed(get_engine().correlations(limit=100))), persist=True
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Shutdown persistence error: %s", exc)


app = FastAPI(
    title="Mini Shark",
    description="Distributed Multi-Point Latency & Packet Loss Tracing System.",
    version="0.4.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)


@app.get("/", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
@app.get("/dashboard.html", response_class=HTMLResponse)
async def serve_dashboard():
    """Serve the Mini-Shark 3D Distributed Network Tracing Observatory."""
    if _STATIC_DASHBOARD.exists():
        return HTMLResponse(_STATIC_DASHBOARD.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>Mini-Shark API</h1><p>Visit <a href='/docs'>/docs</a> for REST documentation.</p>")


@app.get("/health")
async def health_check() -> dict:
    """Basic health check and correlation statistics."""
    hub = get_hub()
    stats = hub.stats
    total = stats["matched"] + stats["unmatched"]
    probes = hub.probe_status()
    return {
        "status": "ok",
        "version": "0.4.0",
        "e3_server": f"{E3_HOST}:{E3_PORT}",
        "probes_connected": probes["total_connected"],
        "correlation_stats": {
            "matched": stats["matched"],
            "unmatched": stats["unmatched"],
            "late": stats["late"],
            "probe2_only": stats["probe2_only"],
            "in_flight": hub.in_flight,
            "loss_rate": round(stats["unmatched"] / max(1, total), 4),
        },
    }


@app.get("/status")
async def system_status() -> dict:
    """Full system and database status."""
    hub = get_hub()
    engine = get_engine()

    db_stats = engine.correlation_stats()
    alerts = engine.alerts(limit=5)

    return {
        "api_port": 8001,
        "e3_port": E3_PORT,
        "hub_stats": hub.stats,
        "database": db_stats,
        "recent_alerts": [
            {
                "category": a.category,
                "severity": a.severity,
                "confidence": a.confidence,
            }
            for a in alerts
        ],
    }
