import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import analytics, audit
from app.api.routes.agent import router as agent_router
from app.api.routes.alert import router as alert_router
from app.api.routes.auth import router as auth_router
from app.api.routes.config_baseline import router as config_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.fim import router as fim_router
from app.api.routes.heartbeat import router as heartbeat_router
from app.api.routes.log import router as log_router
from app.api.routes.websocket import router as ws_router
from app.core.config import settings
from app.core.logger import logger
from app.db.database import close_mongo_connection, connect_to_mongo
from app.services.monitor_service import monitor_agents
from app.services.syslog_service import start_syslog_server


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("🚀 Starting SentinelCM Backend Engine...")

    # 1. Connect to MongoDB Container Instance
    await connect_to_mongo()

    # 2. Start UDP Syslog Server as a non-blocking background task
    syslog_transport = None
    try:
        syslog_transport = await start_syslog_server()
        logger.info("✅ UDP Syslog Server background task initialized successfully.")
    except Exception as e:
        logger.error(f"❌ Failed to start UDP Syslog Server: {e}")

    # 3. Start Agent Heartbeat & Offline Status Monitoring
    monitor_task = asyncio.create_task(monitor_agents())

    yield

    logger.info("🛑 Stopping SentinelCM Backend Engine...")

    # Cancel Agent Monitoring Task
    monitor_task.cancel()

    # Close UDP Transport Socket
    if syslog_transport:
        syslog_transport.close()
        logger.info("🔌 UDP Syslog Server socket closed.")

    # Close MongoDB Connection
    await close_mongo_connection()


app = FastAPI(
    title=getattr(settings, "APP_NAME", "SentinelCM SIEM Platform API"),
    version=getattr(settings, "APP_VERSION", "1.0.0"),
    description="Enterprise SIEM Engine for Centralized Log Ingestion, FIM, Alerting & Threat Analytics",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)


# Global Exception Boundary Handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled Exception on {request.method} {request.url.path}: {str(exc)}", exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "detail": "An internal server error occurred in SentinelCM engine.",
            "error_type": exc.__class__.__name__,
            "path": request.url.path,
        },
    )


# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "*",  # Allows Docker container communication & local agent calls
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Registered API Routers
app.include_router(auth_router)
app.include_router(agent_router)
app.include_router(heartbeat_router)
app.include_router(log_router)
app.include_router(alert_router)
app.include_router(dashboard_router)
app.include_router(config_router)
app.include_router(ws_router)
app.include_router(fim_router)
app.include_router(analytics.router)
app.include_router(audit.router)


@app.get("/", tags=["Health"])
async def root():
    return {
        "message": "Welcome to SentinelCM API",
        "version": getattr(settings, "APP_VERSION", "1.0.0"),
        "status": "Running",
    }


@app.get("/health", tags=["Health"])
async def health():
    return {"status": "healthy", "database": "connected"}