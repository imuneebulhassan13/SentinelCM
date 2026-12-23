import re
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from app.core.dependencies import get_current_user, require_admin
from app.models.agent import get_agent_collection
from app.services.alert_service import create_alert_from_log
from app.services.audit_service import record_audit_log

router = APIRouter(prefix="/logs", tags=["Logs"])


def get_log_collection():
    agent_col = get_agent_collection()
    return agent_col.database["logs"]


class LogIngestSchema(BaseModel):
    agent_id: str
    log_name: str
    message: str
    level: str
    source: str
    event_id: Optional[int] = Field(default=100)
    timestamp: Optional[str] = None


@router.post("/")
@router.post("")
async def receive_log(payload: LogIngestSchema):
    """Agent ingestion endpoint (kept open for endpoint agents)."""
    logs_col = get_log_collection()
    now_dt = datetime.now(timezone.utc)

    if payload.timestamp:
        try:
            clean_ts = payload.timestamp.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            iso_time = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        except Exception:
            iso_time = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    else:
        iso_time = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    doc = payload.model_dump()
    doc["timestamp"] = iso_time

    res = await logs_col.insert_one(doc)
    doc["_id"] = str(res.inserted_id)

    try:
        class DummyLog:
            pass
        log_obj = DummyLog()
        log_obj.agent_id = payload.agent_id
        log_obj.level = payload.level
        log_obj.source = payload.source
        log_obj.message = payload.message
        log_obj.event_id = payload.event_id
        log_obj.timestamp = now_dt

        await create_alert_from_log(log_obj)
    except Exception as alert_err:
        print(f"[Alert Creation Error]: {alert_err}")

    from app.api.routes.websocket import manager
    try:
        await manager.broadcast({"event_type": "NEW_LOG", "data": doc})
    except Exception as ws_err:
        print(f"[WebSocket Broadcast Error]: {ws_err}")

    return {"message": "Log ingested successfully", "id": doc["_id"]}


@router.delete("/clear")
async def clear_old_logs(admin=Depends(require_admin)):
    """Admin-only: Clear logs from MongoDB."""
    logs_col = get_log_collection()
    res = await logs_col.delete_many({})
    admin_name = admin.get("username", "admin")
    try:
        await record_audit_log(
            user=admin_name,
            action="LOGS_CLEAR",
            resource="logs",
            details=f"Cleared {res.deleted_count} log documents",
        )
    except Exception as audit_err:
        print(f"[Audit Log Error]: {audit_err}")
    return {"message": f"Cleared {res.deleted_count} logs"}


@router.get("/")
@router.get("")
async def get_logs(
    search: Optional[str] = Query(None),
    level: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    limit: int = Query(100),
    user=Depends(get_current_user),
):
    logs_col = get_log_collection()
    query = {}

    if search:
        safe_search = re.escape(search)
        query["$or"] = [
            {"log_name": {"$regex": safe_search, "$options": "i"}},
            {"message": {"$regex": safe_search, "$options": "i"}},
            {"agent_id": {"$regex": safe_search, "$options": "i"}},
            {"source": {"$regex": safe_search, "$options": "i"}},
        ]

    if level and level.lower() != "all":
        query["level"] = {"$regex": f"^{re.escape(level)}$", "$options": "i"}

    if source and source.lower() != "all":
        query["source"] = {"$regex": f"^{re.escape(source)}$", "$options": "i"}

    logs = await logs_col.find(query).sort("timestamp", -1).to_list(length=limit)

    for log in logs:
        log["_id"] = str(log["_id"])

    def parse_log_time(l):
        try:
            ts = str(l.get("timestamp", "")).replace("Z", "+00:00")
            dt = datetime.fromisoformat(ts)
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except Exception:
            return datetime.min.replace(tzinfo=timezone.utc)

    logs.sort(key=parse_log_time, reverse=True)

    return {"logs": logs}