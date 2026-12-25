from datetime import datetime, timezone
from typing import Optional

from bson import ObjectId
from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel

from app.core.dependencies import get_current_user, require_admin
from app.models.agent import get_agent_collection
from app.services.audit_service import record_audit_log
from app.services.summarizer_service import generate_incident_summary

router = APIRouter(prefix="/alerts", tags=["Alerts"])


class AlertSummaryRequest(BaseModel):
    refresh: bool = False


def get_collections():
    agent_col = get_agent_collection()
    db = agent_col.database
    return db["alerts"], db["logs"]


def sanitize_doc(doc):
    """Ensure all BSON/ObjectId and datetime fields are JSON-safe."""
    clean = {}
    for k, v in doc.items():
        if isinstance(v, ObjectId):
            clean[k] = str(v)
        elif isinstance(v, datetime):
            clean[k] = v.isoformat()
        else:
            clean[k] = v
    clean["_id"] = str(doc.get("_id", ""))
    return clean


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
    limit: int = Query(default=100, ge=1, le=500),
    user=Depends(get_current_user),
):
    alerts_col, logs_col = get_collections()
    query = {"acknowledged": {"$ne": True}} if open_only else {}

    open_count = await alerts_col.count_documents({"acknowledged": {"$ne": True}})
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
        formatted_alerts.append(a)
        seen_ids.add(a["_id"])

    # Opt-in only: merging raw logs caused duplicate cards for every syslog/error alert
    if include_error_logs:
        log_query = {"level": {"$in": ["Error", "Critical", "High", "error", "critical", "high"]}}
        if open_only:
            log_query["acknowledged"] = {"$ne": True}
        logs_list = (
            await logs_col.find(log_query)
            .sort("timestamp", -1)
            .to_list(length=limit)
        )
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
            formatted_alerts.append(l)
            seen_ids.add(l["_id"])

    formatted_alerts.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)
    return {"alerts": formatted_alerts, "open_count": open_count}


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

    match_query = {"acknowledged": {"$ne": True}}
    if agent_id and agent_id.strip():
        match_query["agent_id"] = agent_id.strip()

    res = await alerts_col.update_many(
        match_query,
        {
            "$set": {
                "acknowledged": True,
                "acknowledged_by": admin_name,
                "acknowledged_at": datetime.now(timezone.utc).isoformat(),
            }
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


@router.patch("/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: str,
    admin=Depends(require_admin),  # JWT-verified Admin-only RBAC
):
    alerts_col, logs_col = get_collections()
    admin_name = admin.get("username", "admin")
    ack_update = {
        "$set": {
            "acknowledged": True,
            "acknowledged_by": admin_name,
            "acknowledged_at": datetime.now(timezone.utc).isoformat(),
        }
    }

    await record_audit_log(
        user=admin_name,
        action="ALERT_ACKNOWLEDGE",
        resource=alert_id,
        details=f"Acknowledged security alert ID: {alert_id}",
    )

    try:
        try:
            query = {"_id": ObjectId(alert_id)}
        except Exception:
            query = {"_id": alert_id}

        res1 = await alerts_col.update_one(query, ack_update)
        res2 = await logs_col.update_one(query, ack_update) if res1.matched_count == 0 else None

        if res1.matched_count == 0 and (res2 is None or res2.matched_count == 0):
            await alerts_col.update_one({"_id": alert_id}, ack_update)
            await logs_col.update_one({"_id": alert_id}, ack_update)

        return {"message": "Alert acknowledged"}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))