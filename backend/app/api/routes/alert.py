from datetime import datetime, timezone
from typing import Any, Literal, Optional

from bson import ObjectId
from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.core.dependencies import get_current_user, require_admin
from app.models.agent import get_agent_collection
from app.services.audit_service import record_audit_log
from app.services.summarizer_service import generate_incident_summary

router = APIRouter(prefix="/alerts", tags=["Alerts"])

VALID_ALERT_STATUSES = {"open", "investigating", "resolved", "false_positive"}
CLOSED_ALERT_STATUSES = {"resolved", "false_positive"}


class AlertSummaryRequest(BaseModel):
    refresh: bool = False


class AlertTriageRequest(BaseModel):
    status: Literal["open", "investigating", "resolved", "false_positive"]
    assigned_to: Optional[str] = Field(default=None, max_length=64)
    resolution_note: Optional[str] = Field(default=None, max_length=1000)


def get_collections():
    agent_col = get_agent_collection()
    db = agent_col.database
    return db["alerts"], db["logs"]


def _to_json_safe(value: Any) -> Any:
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, list):
        return [_to_json_safe(v) for v in value]
    if isinstance(value, dict):
        return {k: _to_json_safe(v) for k, v in value.items()}
    return value


def sanitize_doc(doc: dict) -> dict:
    """Ensure all BSON/ObjectId and datetime fields are JSON-safe."""
    clean = {k: _to_json_safe(v) for k, v in doc.items()}
    clean["_id"] = str(doc.get("_id", ""))
    return clean


def _normalize_status(doc: dict) -> str:
    raw = str(doc.get("status") or "").strip().lower()
    if raw in VALID_ALERT_STATUSES:
        return raw
    return "resolved" if doc.get("acknowledged") is True else "open"


def _build_status_clause(status_value: str) -> dict:
    if status_value == "open":
        return {
            "$or": [
                {"status": "open"},
                {"status": {"$exists": False}, "acknowledged": {"$ne": True}},
                {"status": None, "acknowledged": {"$ne": True}},
            ]
        }
    if status_value == "resolved":
        return {
            "$or": [
                {"status": "resolved"},
                {"status": {"$exists": False}, "acknowledged": True},
                {"status": None, "acknowledged": True},
            ]
        }
    return {"status": status_value}


async def _find_and_update_target(alerts_col, logs_col, alert_id: str, update_doc: dict):
    candidates = []
    try:
        candidates.append({"_id": ObjectId(alert_id)})
    except Exception:
        pass
    candidates.append({"_id": alert_id})

    for col in (alerts_col, logs_col):
        for q in candidates:
            res = await col.update_one(q, update_doc)
            if res.matched_count > 0:
                updated = await col.find_one(q)
                return col.name, updated
    return None, None


@router.get("/")
@router.get("")
async def get_all_alerts(
    include_error_logs: bool = Query(
        default=False,
        description="Include raw Error/Critical log rows alongside dedicated alert documents",
    ),
    open_only: bool = Query(
        default=False,
        description="Return only unacknowledged alerts",
    ),
    status: Optional[str] = Query(
        default=None,
        description="Filter by status: open, investigating, resolved, false_positive",
    ),
    assigned_to: Optional[str] = Query(
        default=None,
        description="Filter alerts assigned to a specific username",
    ),
    limit: int = Query(default=100, ge=1, le=500),
    user=Depends(get_current_user),
):
    alerts_col, logs_col = get_collections()
    clauses = []

    if open_only:
        clauses.append({"acknowledged": {"$ne": True}})

    if status and status.strip().lower() not in ("", "all"):
        st = status.strip().lower()
        if st not in VALID_ALERT_STATUSES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid status '{status}'. Allowed: {', '.join(sorted(VALID_ALERT_STATUSES))}",
            )
        clauses.append(_build_status_clause(st))

    if assigned_to and assigned_to.strip():
        clauses.append({"assigned_to": assigned_to.strip()})

    query = {"$and": clauses} if len(clauses) > 1 else (clauses[0] if clauses else {})

    open_count = await alerts_col.count_documents({"acknowledged": {"$ne": True}})
    investigating_count = await alerts_col.count_documents({"status": "investigating"})
    alerts_list = await alerts_col.find(query).sort("timestamp", -1).to_list(length=limit)

    formatted_alerts = []
    seen_ids = set()

    for raw_a in alerts_list:
        a = sanitize_doc(raw_a)
        if not a.get("title"):
            a["title"] = a.get("log_name", "Security Alert")
        if not a.get("severity"):
            a["severity"] = (
                "High"
                if str(a.get("level", "")).capitalize() in ["Error", "Critical", "High"]
                else "Medium"
            )
        if "message" not in a:
            a["message"] = a.get("log_name", "Security Alert Event")
        if "acknowledged" not in a:
            a["acknowledged"] = False
        a["status"] = _normalize_status(a)
        a.setdefault("assigned_to", None)
        a.setdefault("resolution_note", None)
        a.setdefault("triage_history", [])
        formatted_alerts.append(a)
        seen_ids.add(a["_id"])

    # Opt-in only: merging raw logs caused duplicate cards for every syslog/error alert
    if include_error_logs:
        log_clauses = [
            {"level": {"$in": ["Error", "Critical", "High", "error", "critical", "high"]}},
            *clauses,
        ]
        log_query = {"$and": log_clauses} if len(log_clauses) > 1 else log_clauses[0]
        logs_list = await logs_col.find(log_query).sort("timestamp", -1).to_list(length=limit)
        for raw_l in logs_list:
            l = sanitize_doc(raw_l)
            if l["_id"] in seen_ids:
                continue
            if not l.get("title"):
                l["title"] = l.get("log_name", "Critical Security Event")
            if not l.get("severity"):
                l["severity"] = (
                    "High"
                    if str(l.get("level", "")).capitalize() in ["Error", "Critical", "High"]
                    else "Medium"
                )
            if "acknowledged" not in l:
                l["acknowledged"] = False
            l["status"] = _normalize_status(l)
            l.setdefault("assigned_to", None)
            l.setdefault("resolution_note", None)
            l.setdefault("triage_history", [])
            formatted_alerts.append(l)
            seen_ids.add(l["_id"])

    formatted_alerts.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)
    return {
        "alerts": formatted_alerts,
        "open_count": open_count,
        "investigating_count": investigating_count,
    }


@router.patch("/acknowledge-all")
async def acknowledge_all_alerts(
    agent_id: Optional[str] = Query(
        default=None,
        description="Optional agent_id to limit bulk acknowledgement to one endpoint",
    ),
    admin=Depends(require_admin),
):
    """Bulk-acknowledge all open alerts (or all open alerts for a single agent)."""
    alerts_col, _ = get_collections()
    admin_name = admin.get("username", "admin")
    now_iso = datetime.now(timezone.utc).isoformat()

    match_query = {"acknowledged": {"$ne": True}}
    if agent_id and agent_id.strip():
        match_query["agent_id"] = agent_id.strip()

    res = await alerts_col.update_many(
        match_query,
        {
            "$set": {
                "status": "resolved",
                "acknowledged": True,
                "acknowledged_by": admin_name,
                "acknowledged_at": now_iso,
                "triaged_by": admin_name,
                "triaged_at": now_iso,
                "updated_at": now_iso,
            },
            "$push": {
                "triage_history": {
                    "status": "resolved",
                    "by": admin_name,
                    "at": now_iso,
                    "note": "Bulk acknowledged",
                }
            },
        },
    )

    scope = f"agent:{agent_id.strip()}" if agent_id and agent_id.strip() else "all-alerts"
    await record_audit_log(
        user=admin_name,
        action="ALERT_ACKNOWLEDGE_ALL",
        resource=scope,
        details=f"Bulk acknowledged {res.modified_count} open alert(s) (scope={scope})",
    )

    return {
        "message": f"Acknowledged {res.modified_count} open alert(s)",
        "matched_count": res.matched_count,
        "modified_count": res.modified_count,
    }


@router.post("/{alert_id}/summary")
async def summarize_alert(
    alert_id: str,
    refresh: bool = Query(default=False, description="Bypass cached summary and regenerate"),
    payload: Optional[AlertSummaryRequest] = Body(default=None),
    user=Depends(get_current_user),
):
    """Generate (or return cached) incident summary using MITRE playbooks or optional LLM."""
    force_refresh = bool(refresh or (payload and payload.refresh))
    summary = await generate_incident_summary(alert_id, refresh=force_refresh)
    if not summary:
        raise HTTPException(status_code=404, detail="Alert not found")
    return summary


@router.patch("/{alert_id}/triage")
async def triage_alert(
    alert_id: str,
    payload: AlertTriageRequest,
    admin=Depends(require_admin),  # JWT-verified Admin-only RBAC
):
    """Update alert triage status (open, investigating, resolved, false_positive), assignee, and note."""
    alerts_col, logs_col = get_collections()
    admin_name = admin.get("username", "admin")
    now_iso = datetime.now(timezone.utc).isoformat()

    target_status = payload.status
    is_closed = target_status in CLOSED_ALERT_STATUSES

    set_fields: dict[str, Any] = {
        "status": target_status,
        "acknowledged": is_closed,
        "triaged_by": admin_name,
        "triaged_at": now_iso,
        "updated_at": now_iso,
        "acknowledged_by": admin_name if is_closed else None,
        "acknowledged_at": now_iso if is_closed else None,
    }

    history_entry: dict[str, Any] = {
        "status": target_status,
        "by": admin_name,
        "at": now_iso,
    }

    fields_set = payload.model_fields_set
    if "assigned_to" in fields_set:
        clean_assignee = (payload.assigned_to or "").strip() or None
        set_fields["assigned_to"] = clean_assignee
        history_entry["assigned_to"] = clean_assignee

    if "resolution_note" in fields_set:
        clean_note = (payload.resolution_note or "").strip() or None
        set_fields["resolution_note"] = clean_note
        history_entry["note"] = clean_note

    update_doc = {
        "$set": set_fields,
        "$push": {"triage_history": history_entry},
    }

    col_name, updated = await _find_and_update_target(alerts_col, logs_col, alert_id, update_doc)
    if updated is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    detail_parts = [f"status={target_status}"]
    if "assigned_to" in fields_set:
        detail_parts.append(f"assigned_to={set_fields['assigned_to'] or 'unassigned'}")
    if "resolution_note" in fields_set and set_fields["resolution_note"]:
        detail_parts.append(f"note={set_fields['resolution_note'][:160]}")

    await record_audit_log(
        user=admin_name,
        action="ALERT_TRIAGE",
        resource=alert_id,
        details=f"Triaged alert ({col_name}): " + "; ".join(detail_parts),
    )

    clean_alert = sanitize_doc(updated)
    clean_alert["status"] = _normalize_status(clean_alert)
    clean_alert.setdefault("assigned_to", None)
    clean_alert.setdefault("resolution_note", None)
    clean_alert.setdefault("triage_history", [])

    return {
        "message": f"Alert status updated to {target_status}",
        "source_collection": col_name,
        "alert": clean_alert,
    }


@router.patch("/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: str,
    admin=Depends(require_admin),  # JWT-verified Admin-only RBAC
):
    alerts_col, logs_col = get_collections()
    admin_name = admin.get("username", "admin")
    now_iso = datetime.now(timezone.utc).isoformat()
    ack_update = {
        "$set": {
            "status": "resolved",
            "acknowledged": True,
            "acknowledged_by": admin_name,
            "acknowledged_at": now_iso,
            "triaged_by": admin_name,
            "triaged_at": now_iso,
            "updated_at": now_iso,
        },
        "$push": {
            "triage_history": {
                "status": "resolved",
                "by": admin_name,
                "at": now_iso,
                "note": "Acknowledged",
            }
        },
    }

    col_name, updated = await _find_and_update_target(alerts_col, logs_col, alert_id, ack_update)
    if updated is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    await record_audit_log(
        user=admin_name,
        action="ALERT_ACKNOWLEDGE",
        resource=alert_id,
        details=f"Acknowledged security alert ID: {alert_id} ({col_name})",
    )

    return {"message": "Alert acknowledged", "alert": sanitize_doc(updated)}