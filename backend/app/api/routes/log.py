from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Query, Field
from pydantic import BaseModel
from app.models.agent import get_agent_collection
from app.services.alert_service import create_alert_from_log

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
    logs_col = get_log_collection()
    now_dt = datetime.now(timezone.utc)

    # Clean standardized UTC ISO 8601 string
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

    doc = payload.dict()
    doc["timestamp"] = iso_time

    res = await logs_col.insert_one(doc)
    doc["_id"] = str(res.inserted_id)

    # Automatic alert generation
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

    # Real-time WebSocket Push
    from app.api.routes.websocket import manager
    try:
        await manager.broadcast({"event_type": "NEW_LOG", "data": doc})
    except Exception as ws_err:
        print(f"[WebSocket Broadcast Error]: {ws_err}")

    return {"message": "Log ingested successfully", "id": doc["_id"]}


@router.delete("/clear")
async def clear_old_logs():
    """Clear logs from MongoDB."""
    logs_col = get_log_collection()
    res = await logs_col.delete_many({})
    return {"message": f"Cleared {res.deleted_count} logs"}


@router.get("/")
@router.get("")
async def get_logs(
    search: Optional[str] = Query(None),
    level: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    limit: int = Query(100)
):
    logs_col = get_log_collection()
    query = {}

    if search:
        query["$or"] = [
            {"log_name": {"$regex": search, "$options": "i"}},
            {"message": {"$regex": search, "$options": "i"}},
            {"agent_id": {"$regex": search, "$options": "i"}},
            {"source": {"$regex": search, "$options": "i"}},
        ]

    if level and level.lower() != "all":
        query["level"] = {"$regex": f"^{level}$", "$options": "i"}

    if source and source.lower() != "all":
        query["source"] = {"$regex": f"^{source}$", "$options": "i"}

    # Query MongoDB & applying Python DateTime Descending Sort
    cursor = logs_col.find(query).sort("timestamp", -1)
    logs = await cursor.to_list(length=limit)

    for log in logs:
        log["_id"] = str(log["_id"])

    def parse_log_time(l):
        try:
            ts = l.get("timestamp", "")
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except Exception:
            return datetime.min.replace(tzinfo=timezone.utc)

    logs.sort(key=parse_log_time, reverse=True)

    return {"logs": logs}