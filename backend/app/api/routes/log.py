import re
import shlex
from datetime import datetime, timezone
from typing import Optional


from app.api.agent_auth import verify_agent_api_key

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


def _normalize_iso_utc(raw_ts: Optional[str]) -> Optional[str]:
    if not raw_ts or not raw_ts.strip():
        return None
    try:
        clean = raw_ts.strip().replace(" ", "T").replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    except ValueError:
        return None


def _tokenize_query(raw_search: str) -> list[str]:
    try:
        return shlex.split(raw_search)
    except ValueError:
        return raw_search.split()

async def build_log_mongo_query(
    search: Optional[str] = None,
    level: Optional[str] = None,
    source: Optional[str] = None,
    agent_id: Optional[str] = None,
    event_id: Optional[int] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
) -> dict:
    """Build reusable MongoDB filter for Live Logs and Saved Custom Dashboards."""
    agent_col = get_agent_collection()
    and_clauses = []

    async def resolve_agent_ids(term: str) -> list[str]:
        safe = re.escape(term)
        docs = await agent_col.find(
            {
                "$or": [
                    {"agent_id": {"$regex": safe, "$options": "i"}},
                    {"hostname": {"$regex": safe, "$options": "i"}},
                ]
            },
            {"agent_id": 1},
        ).to_list(length=50)
        return [d["agent_id"] for d in docs if d.get("agent_id")]

    if search and search.strip():
        for token in _tokenize_query(search.strip()):
            if ":" in token:
                key, val = token.split(":", 1)
                k = key.lower().strip()
                v = val.strip()
                if not v:
                    continue

                if k == "level":
                    and_clauses.append({"level": {"$regex": re.escape(v), "$options": "i"}})
                elif k == "source":
                    and_clauses.append({"source": {"$regex": re.escape(v), "$options": "i"}})
                elif k in ("agent", "agent_id"):
                    matched_ids = await resolve_agent_ids(v)
                    if matched_ids:
                        and_clauses.append({"agent_id": {"$in": matched_ids}})
                    else:
                        and_clauses.append({"agent_id": {"$regex": re.escape(v), "$options": "i"}})
                elif k in ("event", "event_id") and re.fullmatch(r"-?\d+", v):
                    and_clauses.append({"event_id": int(v)})
                else:
                    safe_tok = re.escape(token)
                    and_clauses.append({
                        "$or": [
                            {"log_name": {"$regex": safe_tok, "$options": "i"}},
                            {"message": {"$regex": safe_tok, "$options": "i"}},
                            {"agent_id": {"$regex": safe_tok, "$options": "i"}},
                            {"source": {"$regex": safe_tok, "$options": "i"}},
                        ]
                    })
            else:
                safe_term = re.escape(token)
                or_conditions = [
                    {"log_name": {"$regex": safe_term, "$options": "i"}},
                    {"message": {"$regex": safe_term, "$options": "i"}},
                    {"agent_id": {"$regex": safe_term, "$options": "i"}},
                    {"source": {"$regex": safe_term, "$options": "i"}},
                ]
                matched_ids = await resolve_agent_ids(token)
                if matched_ids:
                    or_conditions.append({"agent_id": {"$in": matched_ids}})
                if re.fullmatch(r"-?\d+", token):
                    or_conditions.append({"event_id": int(token)})
                and_clauses.append({"$or": or_conditions})

    if level and level.lower() != "all":
        and_clauses.append({"level": {"$regex": re.escape(level), "$options": "i"}})

    if source and source.lower() != "all":
        and_clauses.append({"source": {"$regex": re.escape(source), "$options": "i"}})

    if agent_id and agent_id.lower() != "all":
        matched_ids = await resolve_agent_ids(agent_id)
        if matched_ids:
            and_clauses.append({"agent_id": {"$in": matched_ids}})
        else:
            and_clauses.append({"agent_id": {"$regex": re.escape(agent_id), "$options": "i"}})

    if event_id is not None:
        and_clauses.append({"event_id": int(event_id)})

    ts_filter = {}
    iso_start = _normalize_iso_utc(start_time)
    iso_end = _normalize_iso_utc(end_time)
    if iso_start:
        ts_filter["$gte"] = iso_start
    if iso_end:
        ts_filter["$lte"] = iso_end
    if ts_filter:
        and_clauses.append({"timestamp": ts_filter})

    return {"$and": and_clauses} if and_clauses else {}


class LogIngestSchema(BaseModel):
    agent_id: str
    log_name: str
    message: str
    level: str
    source: str
    event_id: Optional[int] = Field(default=100)
    timestamp: Optional[str] = None


@router.post("/", dependencies=[Depends(verify_agent_api_key)])
@router.post("", dependencies=[Depends(verify_agent_api_key)])
async def receive_log(payload: LogIngestSchema):
    """Authenticated agent ingestion endpoint (requires X-API-Key)."""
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
    agent_id: Optional[str] = Query(None),
    event_id: Optional[int] = Query(None),
    start_time: Optional[str] = Query(None),
    end_time: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    user=Depends(get_current_user),
):
    logs_col = get_log_collection()
    query = await build_log_mongo_query(
        search=search,
        level=level,
        source=source,
        agent_id=agent_id,
        event_id=event_id,
        start_time=start_time,
        end_time=end_time,
    )
    logs = await logs_col.find(query).sort("timestamp", -1).to_list(length=limit)

    for log in logs:
        log["_id"] = str(log["_id"])

    return {"logs": logs, "count": len(logs)}