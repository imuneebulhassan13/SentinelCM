import asyncio
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.routes import analytics, audit
from app.api.routes.agent import router as agent_router
from app.api.routes.alert import router as alert_router
from app.api.routes.auth import router as auth_router
from app.api.routes.config_baseline import router as config_router
from app.api.routes.custom_dashboards import (
    router as custom_dashboards_router,
    seed_default_custom_dashboards,
)
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.fim import router as fim_router
from app.api.routes.log import router as log_router
from app.api.routes.rules import router as rules_router
from app.api.routes.system import router as system_router
from app.api.routes.websocket import router as ws_router
from app.core.config import settings
from app.core.logger import logger
from app.db.database import close_mongo_connection, connect_to_mongo
from app.services.archive_service import start_archive_scheduler, stop_archive_scheduler
from app.services.correlation_service import reload_rules_cache, seed_default_rules
from app.services.monitor_service import monitor_agents
from app.services.syslog_service import start_syslog_server


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting SentinelCM Backend Engine...")

    # 1. Connect to MongoDB Container Instance
    await connect_to_mongo()

    # 2. Seed default rules & warm in-memory Correlation Engine cache
    try:
        await seed_default_rules()
        cached = await reload_rules_cache()
        logger.info(f"[OK] Correlation Rule Engine initialized ({len(cached)} active rules).")
    except Exception as e:
        logger.error(f"[ERROR] Failed to initialize Correlation Rule Engine: {e}")

    try:
        seeded_cd = await seed_default_custom_dashboards()
        if seeded_cd:
            logger.info(f"[OK] Seeded {seeded_cd} default custom dashboards.")
    except Exception as e:
        logger.error(f"[ERROR] Failed to seed default custom dashboards: {e}")

    # 3. Start UDP Syslog Server as a non-blocking background task
    syslog_transport = None
    try:
        syslog_transport = await start_syslog_server()
        logger.info("[OK] UDP Syslog Server background task initialized successfully.")
    except Exception as e:
        logger.error(f"[ERROR] Failed to start UDP Syslog Server: {e}")

    # 4. Start Agent Heartbeat & Offline Status Monitoring
    monitor_task = asyncio.create_task(monitor_agents())

    # 5. Start Automated .json.gz Log Archive Scheduler
    try:
        start_archive_scheduler()
    except Exception as e:
        logger.error(f"[ERROR] Failed to start Log Archive Scheduler: {e}")

    yield

    logger.info("Stopping SentinelCM Backend Engine...")

    try:
        stop_archive_scheduler()
    except Exception as e:
        logger.warning(f"[WARN] Error stopping Log Archive Scheduler: {e}")

    monitor_task.cancel()
    try:
        await monitor_task
    except asyncio.CancelledError:
        pass

    if syslog_transport:
        syslog_transport.close()
        logger.info("[STOP] UDP Syslog Server socket closed.")

    await close_mongo_connection()


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response


app = FastAPI(
    title=getattr(settings, "APP_NAME", "SentinelCM SIEM Platform API"),
    version=getattr(settings, "APP_VERSION", "2.0.0"),
    description="Enterprise SIEM Engine for Centralized Log Ingestion, FIM, Correlation Rules & Threat Analytics",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(
        f"Unhandled Exception on {request.method} {request.url.path}: {str(exc)}",
        exc_info=True,
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "detail": "An internal server error occurred in SentinelCM engine.",
            "error_type": exc.__class__.__name__,
            "path": request.url.path,
        },
    )


app.add_middleware(SecurityHeadersMiddleware)

allowed_origins = [
    o.strip()
    for o in os.getenv(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000",
    ).split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Registered API Routers
app.include_router(auth_router)
app.include_router(agent_router)
app.include_router(log_router)
app.include_router(alert_router)
app.include_router(rules_router)
app.include_router(system_router)
app.include_router(dashboard_router)
app.include_router(config_router)
app.include_router(ws_router)
app.include_router(fim_router)
app.include_router(analytics.router)
app.include_router(audit.router)
app.include_router(custom_dashboards_router)


@app.get("/", tags=["Health"])
async def root():
    return {
        "message": "Welcome to SentinelCM API",
        "version": getattr(settings, "APP_VERSION", "2.0.0"),
        "status": "Running",
    }


@app.get("/health", tags=["Health"])
async def health():
    return {"status": "healthy", "database": "connected"}