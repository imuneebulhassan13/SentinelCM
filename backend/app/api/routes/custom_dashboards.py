from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.api.routes.log import (
    _normalize_iso_utc,
    build_log_mongo_query,
    get_log_collection,
)
from app.core.dependencies import get_current_user
from app.models.agent import get_agent_collection
from app.services.audit_service import record_audit_log

router = APIRouter(prefix="/custom-dashboards", tags=["Custom Dashboards"])

TimeMode = Literal["relative", "fixed"]
RelativeRange = Literal["15m", "1h", "6h", "24h", "7d", "30d", "all"]
Visibility = Literal["private", "shared"]

RANGE_DELTAS = {
    "15m": timedelta(minutes=15),
    "1h": timedelta(hours=1),
    "6h": timedelta(hours=6),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}

PRESET_DASHBOARDS = [
    {
        "name": "Auth & Failed Logins",
        "description": "Monitors failed authentication attempts and brute-force activity across endpoints.",
        "search": "failed",
        "level": "all",
        "source": "all",
        "agent_id": "all",
        "event_id": None,
        "time_mode": "relative",
        "relative_range": "24h",
        "start_time": None,
        "end_time": None,
        "visibility": "shared",
        "log_limit": 50,
        "is_preset": True,
    },
    {
        "name": "FIM Integrity Drift",
        "description": "Tracks File Integrity Monitoring modifications and drift events over the last 7 days.",
        "search": "source:FIM",
        "level": "all",
        "source": "all",
        "agent_id": "all",
        "event_id": None,
        "time_mode": "relative",
        "relative_range": "7d",
        "start_time": None,
        "end_time": None,
        "visibility": "shared",
        "log_limit": 50,
        "is_preset": True,
    },
    {
        "name": "System & Security Errors",
        "description": "Highlights Error-level logs across Windows, Linux, and Syslog sources.",
        "search": "",
        "level": "Error",
        "source": "all",
        "agent_id": "all",
        "event_id": None,
        "time_mode": "relative",
        "relative_range": "24h",
        "start_time": None,
        "end_time": None,
        "visibility": "shared",
        "log_limit": 50,
        "is_preset": True,
    },
]


def get_custom_dashboard_collection():
    return get_agent_collection().database["custom_dashboards"]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _serialize(doc: dict) -> dict:
    doc["id"] = str(doc.pop("_id"))
    return doc


def _parse_iso_dt(raw: Optional[str]) -> Optional[datetime]:
    iso = _normalize_iso_utc(raw)
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None


def _pick_bucket_spec(
    rel_range: Optional[str],
    start_iso: Optional[str],
    end_iso: Optional[str],
) -> tuple[str, int]:
    if rel_range == "15m":
        return ("minute", 1)
    if rel_range == "1h":
        return ("minute", 5)
    if rel_range == "6h":
        return ("minute", 30)
    if rel_range == "24h":
        return ("hour", 1)
    if rel_range == "7d":
        return ("hour", 6)
    if rel_range == "30d":
        return ("day", 1)

    start_dt = _parse_iso_dt(start_iso)
    end_dt = _parse_iso_dt(end_iso) or datetime.now(timezone.utc)
    if start_dt:
        span_hours = max((end_dt - start_dt).total_seconds() / 3600.0, 0.25)
        if span_hours <= 2:
            return ("minute", 5)
        if span_hours <= 12:
            return ("minute", 30)
        if span_hours <= 72:
            return ("hour", 1)
        if span_hours <= 24 * 14:
            return ("hour", 6)
    return ("day", 1)


def _resolve_time_window(
    time_mode: str,
    relative_range: str,
    start_time: Optional[str],
    end_time: Optional[str],
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    if time_mode == "fixed":
        return (_normalize_iso_utc(start_time), _normalize_iso_utc(end_time), None)
    if relative_range == "all":
        return (None, None, "all")
    now_dt = datetime.now(timezone.utc)
    delta = RANGE_DELTAS.get(relative_range, timedelta(hours=24))
    start_iso = (now_dt - delta).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    end_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return (start_iso, end_iso, relative_range)


async def seed_default_custom_dashboards() -> int:
    col = get_custom_dashboard_collection()
    if await col.count_documents({}) > 0:
        return 0
    now = _now_iso()
    docs = [
        {**preset, "created_by": "system", "created_at": now, "updated_at": now}
        for preset in PRESET_DASHBOARDS
    ]
    await col.insert_many(docs)
    return len(docs)


async def _get_doc_or_404(dashboard_id: str) -> dict:
    if not ObjectId.is_valid(dashboard_id):
        raise HTTPException(status_code=400, detail="Invalid dashboard ID format.")
    doc = await get_custom_dashboard_collection().find_one({"_id": ObjectId(dashboard_id)})
    if not doc:
        raise HTTPException(status_code=404, detail="Custom dashboard not found.")
    return doc


async def _safe_audit(username: str, action: str, details: str) -> None:
    try:
        await record_audit_log(
            user=username,
            action=action,
            resource="custom_dashboards",
            details=details,
        )
    except Exception as err:
        print(f"[Audit Log Error]: {err}")


class CustomDashboardCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    description: Optional[str] = Field(default="", max_length=300)
    search: Optional[str] = Field(default="", max_length=400)
    level: Optional[str] = Field(default="all", max_length=40)
    source: Optional[str] = Field(default="all", max_length=80)
    agent_id: Optional[str] = Field(default="all", max_length=120)
    event_id: Optional[int] = None
    time_mode: TimeMode = "relative"
    relative_range: RelativeRange = "24h"
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    visibility: Visibility = "private"
    log_limit: int = Field(default=50, ge=10, le=500)


class CustomDashboardUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=80)
    description: Optional[str] = Field(default=None, max_length=300)
    search: Optional[str] = Field(default=None, max_length=400)
    level: Optional[str] = Field(default=None, max_length=40)
    source: Optional[str] = Field(default=None, max_length=80)
    agent_id: Optional[str] = Field(default=None, max_length=120)
    event_id: Optional[int] = None
    time_mode: Optional[TimeMode] = None
    relative_range: Optional[RelativeRange] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    visibility: Optional[Visibility] = None
    log_limit: Optional[int] = Field(default=None, ge=10, le=500)


@router.get("/")
@router.get("")
async def list_custom_dashboards(user=Depends(get_current_user)):
    col = get_custom_dashboard_collection()
    is_admin = user.get("role") == "admin"
    username = user.get("username", "unknown")

    query = {} if is_admin else {"$or": [{"visibility": "shared"}, {"created_by": username}]}
    docs = await col.find(query).sort([("is_preset", -1), ("updated_at", -1)]).to_list(length=200)
    return {"dashboards": [_serialize(d) for d in docs], "count": len(docs)}


@router.post("/", status_code=status.HTTP_201_CREATED)
@router.post("", status_code=status.HTTP_201_CREATED)
async def create_custom_dashboard(
    payload: CustomDashboardCreate,
    user=Depends(get_current_user),
):
    is_admin = user.get("role") == "admin"
    username = user.get("username", "unknown")

    if payload.visibility == "shared" and not is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only admins can publish shared SOC dashboards.",
        )

    start_iso = _normalize_iso_utc(payload.start_time) if payload.time_mode == "fixed" else None
    end_iso = _normalize_iso_utc(payload.end_time) if payload.time_mode == "fixed" else None
    if payload.time_mode == "fixed" and not (start_iso or end_iso):
        raise HTTPException(
            status_code=400,
            detail="Fixed time mode requires a valid start_time or end_time.",
        )

    now = _now_iso()
    doc = {
        "name": payload.name.strip(),
        "description": (payload.description or "").strip(),
        "search": (payload.search or "").strip(),
        "level": (payload.level or "all").strip() or "all",
        "source": (payload.source or "all").strip() or "all",
        "agent_id": (payload.agent_id or "all").strip() or "all",
        "event_id": payload.event_id,
        "time_mode": payload.time_mode,
        "relative_range": payload.relative_range,
        "start_time": start_iso,
        "end_time": end_iso,
        "visibility": payload.visibility,
        "log_limit": payload.log_limit,
        "is_preset": False,
        "created_by": username,
        "created_at": now,
        "updated_at": now,
    }
    res = await get_custom_dashboard_collection().insert_one(doc)
    doc["_id"] = res.inserted_id

    await _safe_audit(
        username,
        "CUSTOM_DASHBOARD_CREATE",
        f"Created '{doc['name']}' ({doc['visibility']}) query='{doc['search']}'",
    )
    return _serialize(doc)


@router.get("/{dashboard_id}")
async def get_custom_dashboard(dashboard_id: str, user=Depends(get_current_user)):
    doc = await _get_doc_or_404(dashboard_id)
    is_admin = user.get("role") == "admin"
    username = user.get("username", "unknown")
    if doc.get("visibility") != "shared" and doc.get("created_by") != username and not is_admin:
        raise HTTPException(status_code=403, detail="Access denied to this private dashboard.")
    return _serialize(doc)


@router.put("/{dashboard_id}")
async def update_custom_dashboard(
    dashboard_id: str,
    payload: CustomDashboardUpdate,
    user=Depends(get_current_user),
):
    doc = await _get_doc_or_404(dashboard_id)
    is_admin = user.get("role") == "admin"
    username = user.get("username", "unknown")

    if not is_admin and doc.get("created_by") != username:
        raise HTTPException(status_code=403, detail="Not authorized to modify this dashboard.")

    updates = payload.model_dump(exclude_unset=True)
    if (updates.get("visibility") == "shared" or doc.get("visibility") == "shared") and not is_admin:
        raise HTTPException(
            status_code=403,
            detail="Only admins can edit or publish shared SOC dashboards.",
        )

    for str_field in ("name", "description", "search", "level", "source", "agent_id"):
        if str_field in updates and updates[str_field] is not None:
            updates[str_field] = updates[str_field].strip()

    merged_mode = updates.get("time_mode", doc.get("time_mode", "relative"))
    if merged_mode == "fixed":
        s_raw = updates.get("start_time", doc.get("start_time"))
        e_raw = updates.get("end_time", doc.get("end_time"))
        s_iso = _normalize_iso_utc(s_raw)
        e_iso = _normalize_iso_utc(e_raw)
        if not (s_iso or e_iso):
            raise HTTPException(
                status_code=400,
                detail="Fixed time mode requires a valid start_time or end_time.",
            )
        updates["start_time"] = s_iso
        updates["end_time"] = e_iso
    elif "time_mode" in updates:
        updates["start_time"] = None
        updates["end_time"] = None

    updates["updated_at"] = _now_iso()
    await get_custom_dashboard_collection().update_one(
        {"_id": ObjectId(dashboard_id)}, {"$set": updates}
    )
    updated = await _get_doc_or_404(dashboard_id)
    await _safe_audit(username, "CUSTOM_DASHBOARD_UPDATE", f"Updated '{updated['name']}'")
    return _serialize(updated)


@router.delete("/{dashboard_id}")
async def delete_custom_dashboard(dashboard_id: str, user=Depends(get_current_user)):
    doc = await _get_doc_or_404(dashboard_id)
    is_admin = user.get("role") == "admin"
    username = user.get("username", "unknown")

    if not is_admin and doc.get("created_by") != username:
        raise HTTPException(status_code=403, detail="Not authorized to delete this dashboard.")

    await get_custom_dashboard_collection().delete_one({"_id": ObjectId(dashboard_id)})
    await _safe_audit(username, "CUSTOM_DASHBOARD_DELETE", f"Deleted '{doc.get('name', dashboard_id)}'")
    return {"message": "Custom dashboard deleted", "id": dashboard_id}


@router.get("/{dashboard_id}/data")
async def get_custom_dashboard_data(
    dashboard_id: str,
    override_range: Optional[RelativeRange] = Query(default=None),
    override_start: Optional[str] = Query(default=None),
    override_end: Optional[str] = Query(default=None),
    limit: Optional[int] = Query(default=None, ge=10, le=500),
    user=Depends(get_current_user),
):
    doc = await _get_doc_or_404(dashboard_id)
    is_admin = user.get("role") == "admin"
    username = user.get("username", "unknown")

    if doc.get("visibility") != "shared" and doc.get("created_by") != username and not is_admin:
        raise HTTPException(status_code=403, detail="Access denied to this private dashboard.")

    if override_start or override_end:
        start_iso, end_iso, rel_key = _resolve_time_window(
            "fixed", "all", override_start, override_end
        )
    elif override_range:
        start_iso, end_iso, rel_key = _resolve_time_window(
            "relative", override_range, None, None
        )
    else:
        start_iso, end_iso, rel_key = _resolve_time_window(
            doc.get("time_mode", "relative"),
            doc.get("relative_range", "24h"),
            doc.get("start_time"),
            doc.get("end_time"),
        )

    mongo_query = await build_log_mongo_query(
        search=doc.get("search") or None,
        level=doc.get("level") or None,
        source=doc.get("source") or None,
        agent_id=doc.get("agent_id") or None,
        event_id=doc.get("event_id"),
        start_time=start_iso,
        end_time=end_iso,
    )

    bucket_unit, bucket_size = _pick_bucket_spec(rel_key, start_iso, end_iso)
    logs_col = get_log_collection()
    agent_col = get_agent_collection()

    pipeline = [
        {"$match": mongo_query},
        {
            "$facet": {
                "summary": [
                    {
                        "$group": {
                            "_id": None,
                            "total": {"$sum": 1},
                            "high_severity": {
                                "$sum": {
                                    "$cond": [
                                        {
                                            "$in": [
                                                {"$toLower": {"$ifNull": ["$level", ""]}},
                                                ["critical", "error", "high"],
                                            ]
                                        },
                                        1,
                                        0,
                                    ]
                                }
                            },
                            "warnings": {
                                "$sum": {
                                    "$cond": [
                                        {
                                            "$eq": [
                                                {"$toLower": {"$ifNull": ["$level", ""]}},
                                                "warning",
                                            ]
                                        },
                                        1,
                                        0,
                                    ]
                                }
                            },
                            "unique_agents": {"$addToSet": "$agent_id"},
                            "unique_sources": {"$addToSet": "$source"},
                            "unique_events": {"$addToSet": "$event_id"},
                        }
                    },
                    {
                        "$project": {
                            "_id": 0,
                            "total": 1,
                            "high_severity": 1,
                            "warnings": 1,
                            "unique_agents": {"$size": "$unique_agents"},
                            "unique_sources": {"$size": "$unique_sources"},
                            "unique_events": {"$size": "$unique_events"},
                        }
                    },
                ],
                "by_level": [
                    {"$group": {"_id": {"$ifNull": ["$level", "Unknown"]}, "count": {"$sum": 1}}},
                    {"$sort": {"count": -1}},
                    {"$limit": 8},
                    {"$project": {"_id": 0, "name": "$_id", "count": 1}},
                ],
                "top_agents": [
                    {"$group": {"_id": {"$ifNull": ["$agent_id", "unknown"]}, "count": {"$sum": 1}}},
                    {"$sort": {"count": -1}},
                    {"$limit": 5},
                    {"$project": {"_id": 0, "agent_id": "$_id", "count": 1}},
                ],
                "top_sources": [
                    {"$group": {"_id": {"$ifNull": ["$source", "unknown"]}, "count": {"$sum": 1}}},
                    {"$sort": {"count": -1}},
                    {"$limit": 5},
                    {"$project": {"_id": 0, "name": "$_id", "count": 1}},
                ],
                "top_event_ids": [
                    {"$match": {"event_id": {"$ne": None}}},
                    {"$group": {"_id": "$event_id", "count": {"$sum": 1}}},
                    {"$sort": {"count": -1}},
                    {"$limit": 5},
                    {"$project": {"_id": 0, "event_id": "$_id", "count": 1}},
                ],
                "timeline": [
                    {
                        "$addFields": {
                            "_ts_dt": {
                                "$dateFromString": {
                                    "dateString": "$timestamp",
                                    "onError": None,
                                    "onNull": None,
                                }
                            }
                        }
                    },
                    {"$match": {"_ts_dt": {"$ne": None}}},
                    {
                        "$group": {
                            "_id": {
                                "$dateTrunc": {
                                    "date": "$_ts_dt",
                                    "unit": bucket_unit,
                                    "binSize": bucket_size,
                                }
                            },
                            "count": {"$sum": 1},
                        }
                    },
                    {"$sort": {"_id": -1}},
                    {"$limit": 120},
                    {
                        "$project": {
                            "_id": 0,
                            "bucket": {
                                "$dateToString": {"format": "%Y-%m-%dT%H:%MZ", "date": "$_id"}
                            },
                            "count": 1,
                        }
                    },
                ],
            }
        },
    ]

    agg_rows = await logs_col.aggregate(pipeline, allowDiskUse=True).to_list(length=1)
    facet = agg_rows[0] if agg_rows else {}

    summary_list = facet.get("summary") or []
    summary = summary_list[0] if summary_list else {
        "total": 0,
        "high_severity": 0,
        "warnings": 0,
        "unique_agents": 0,
        "unique_sources": 0,
        "unique_events": 0,
    }

    # Resolve hostnames for top_agents and recent logs
    agents_docs = await agent_col.find({}, {"agent_id": 1, "hostname": 1}).to_list(length=200)
    hostname_map = {a["agent_id"]: a.get("hostname") or a["agent_id"] for a in agents_docs if a.get("agent_id")}

    top_agents = [
        {
            "agent_id": item["agent_id"],
            "name": hostname_map.get(item["agent_id"], item["agent_id"]),
            "count": item["count"],
        }
        for item in facet.get("top_agents", [])
    ]

    timeline = list(reversed(facet.get("timeline", [])))

    effective_limit = limit or doc.get("log_limit", 50)
    logs = await logs_col.find(mongo_query).sort("timestamp", -1).to_list(length=effective_limit)
    for row in logs:
        row["_id"] = str(row["_id"])
        row["hostname"] = hostname_map.get(row.get("agent_id"), row.get("agent_id"))

    return {
        "dashboard": _serialize(dict(doc)),
        "window": {
            "start_time": start_iso,
            "end_time": end_iso,
            "relative_range": rel_key,
            "bucket_unit": bucket_unit,
            "bucket_size": bucket_size,
        },
        "summary": summary,
        "by_level": facet.get("by_level", []),
        "top_agents": top_agents,
        "top_sources": facet.get("top_sources", []),
        "top_event_ids": facet.get("top_event_ids", []),
        "timeline": timeline,
        "logs": logs,
        "generated_at": _now_iso(),
    }