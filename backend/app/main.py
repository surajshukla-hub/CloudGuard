import logging

from fastapi import APIRouter, FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app import __version__
from app.config import get_settings
from app.db import get_engine
from app.modules.alerts.router import router as alerts_router
from app.modules.auth.router import router as auth_router
from app.modules.ingest.router import router as ingest_router
from app.modules.metrics.router import router as metrics_router
from app.modules.overview.router import router as overview_router
from app.modules.security.router import router as security_router
from app.modules.servers.router import router as servers_router
from app.modules.users.router import router as users_router

logging.basicConfig(
    level=get_settings().log_level,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

app = FastAPI(
    title="CloudGuard API",
    version=__version__,
    description="Self-hosted Linux infrastructure monitoring. Dashboard endpoints use a "
    "session cookie plus X-CSRF-Token; agent endpoints use a Bearer API key.",
    docs_url="/api/docs",
    redoc_url=None,
    openapi_url="/api/openapi.json",
)

api = APIRouter(prefix="/api/v1")
for r in (
    auth_router,
    users_router,
    servers_router,
    metrics_router,
    ingest_router,
    alerts_router,
    overview_router,
    security_router,
):
    api.include_router(r)


@api.get("/health", tags=["health"])
def health():
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - health must not leak internals
        return JSONResponse({"status": "degraded", "database": "unreachable"}, status_code=503)
    return {"status": "ok", "version": __version__}


app.include_router(api)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Cache-Control", "no-store")
    return response
