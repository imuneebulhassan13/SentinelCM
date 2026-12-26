import re
from datetime import datetime, timezone
from types import SimpleNamespace

from fastapi import APIRouter, Depends, HTTPException

from fastapi import Depends
from app.api.agent_auth import verify_agent_api_key

from app.core.dependencies import get_current_user, require_admin
from app.db.database import get_database
from app.models.alert import get_alert_collection
from app.models.log import get_log_collection
from app.services.audit_service import record_audit_log
from app.services.correlation_service import evaluate_correlation_rules
from app.services.notification_service import schedule_alert_notification

router = APIRouter(prefix="/fim", tags=["FIM"])
MAX_RESTORE_ATTEMPTS = 3


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def normalize_path(path: str) -> str:
    return str(path).replace("\\", "/").strip()


@router.get("/baselines")
@router.get("/baselines/")
async def get_fim_baselines(user=Depends(get_current_user)):
    """Return all FIM baselines (Admin & Analyst read-only access)."""
    db = get_database()
    cursor = db.fim_baselines.find(
        {}, {"content": 0, "content_b64": 0}
    ).sort("updated_at", -1)
    baselines = await cursor.to_list(length=500)

    for b in baselines:
        b["_id"] = str(b["_id"])

    return {"baselines": baselines}


@router.post("/check", dependencies=[Depends(verify_agent_api_key)])
@router.post("/check/", dependencies=[Depends(verify_agent_api_key)])
async def check_fim_integrity(payload: dict):
    """Agent endpoint: create baseline v1, detect drift, or fulfill pending restore."""
    agent_id = payload.get("agent_id")
    raw_path = payload.get("file_path") or payload.get("path") or payload.get("filename")
    file_hash = (
        payload.get("hash")
        or payload.get("sha256")
        or payload.get("file_hash")
        or payload.get("current_hash")
    )
    content = payload.get("content")
    content_b64 = payload.get("content_b64")

    if not agent_id or not raw_path or not file_hash:
        raise HTTPException(
            status_code=400,
            detail=f"Missing agent_id, file_path, or hash. Received keys: {list(payload.keys())}",
        )

    file_path = normalize_path(raw_path)
    now_str = utc_now_iso()
    db = get_database()

    existing = await db.fim_baselines.find_one(
        {"agent_id": agent_id, "file_path": file_path}
    )

    # 1. First time seeing this file on this agent -> Create Baseline v1
    if not existing:
        doc = {
            "agent_id": agent_id,
            "file_path": file_path,
            "hash": file_hash,
            "baseline_hash": file_hash,
            "version": 1,
            "drift": False,
            "status": "In Sync",
            "restore_attempts": 0,
            "content": content,
            "content_b64": content_b64,
            "created_at": now_str,
            "updated_at": now_str,
            "timestamp": now_str,
        }
        await db.fim_baselines.insert_one(doc)
        return {
            "status": "baseline_created",
            "drift": False,
            "version": 1,
            "message": "Baseline created successfully",
        }

    baseline_hash = existing.get("baseline_hash") or existing.get("hash")

    # 2. If Admin previously queued a Restore command
    if existing.get("status") == "restore_required":
        if file_hash == baseline_hash:
            await db.fim_baselines.update_one(
                {"_id": existing["_id"]},
                {
                    "$set": {
                        "hash": file_hash,
                        "drift": False,
                        "status": "In Sync",
                        "restore_attempts": 0,
                        "updated_at": now_str,
                        "timestamp": now_str,
                    },
                    "$unset": {"restore_error": ""},
                },
            )
            return {
                "status": "restored",
                "drift": False,
                "baseline_hash": baseline_hash,
                "version": existing.get("version", 1),
                "message": "File restored and back in sync",
            }

        attempts = int(existing.get("restore_attempts", 0))
        if attempts >= MAX_RESTORE_ATTEMPTS:
            err_msg = (
                f"Auto-heal stopped after {MAX_RESTORE_ATTEMPTS} attempts "
                f"(hash mismatch or file locked)."
            )
            await db.fim_baselines.update_one(
                {"_id": existing["_id"]},
                {
                    "$set": {
                        "drift": True,
                        "status": "Drift Detected",
                        "restore_error": err_msg,
                        "updated_at": now_str,
                        "timestamp": now_str,
                    }
                },
            )
            return {
                "status": "restore_failed",
                "drift": True,
                "baseline_hash": baseline_hash,
                "message": err_msg,
            }

        await db.fim_baselines.update_one(
            {"_id": existing["_id"]},
            {"$set": {"restore_attempts": attempts + 1, "updated_at": now_str}},
        )
        return {
            "status": "restore_required",
            "action": "restore",
            "drift": True,
            "file_path": file_path,
            "baseline_hash": baseline_hash,
            "content_b64": existing.get("content_b64"),
            "content": existing.get("content"),
        }

    # 3. Hash matches baseline -> Healthy / In Sync
    if file_hash == baseline_hash:
        update_fields = {
            "hash": file_hash,
            "drift": False,
            "status": "In Sync",
            "restore_attempts": 0,
            "updated_at": now_str,
            "timestamp": now_str,
        }
        if content_b64 and not existing.get("content_b64"):
            update_fields["content_b64"] = content_b64
        if content is not None and not existing.get("content"):
            update_fields["content"] = content

        await db.fim_baselines.update_one(
            {"_id": existing["_id"]}, {"$set": update_fields}
        )
        return {
            "status": "ok",
            "drift": False,
            "version": existing.get("version", 1),
            "message": "File integrity verified",
        }

    # 4. Hash mismatch -> Drift Detected (avoid duplicate alert spam for same hash)
    if existing.get("drift") is True and existing.get("hash") == file_hash:
        return {
            "status": "drift_detected",
            "drift": True,
            "version": existing.get("version", 1),
            "message": "Drift already recorded",
        }

    new_version = existing.get("version", 1) + 1
    await db.fim_baselines.update_one(
        {"_id": existing["_id"]},
        {
            "$set": {
                "hash": file_hash,
                "version": new_version,
                "drift": True,
                "status": "Drift Detected",
                "updated_at": now_str,
                "timestamp": now_str,
            }
        },
    )

    drift_message = (
        f"Unauthorized change detected in '{file_path}' (v{new_version}). "
        f"Expected {baseline_hash[:12]}..., got {file_hash[:12]}..."
    )

    logs = get_log_collection()
    log_doc = {
        "agent_id": agent_id,
        "event_id": 9001,
        "source": "FIM Engine",
        "level": "Error",
        "log_name": "File Integrity Drift",
        "message": drift_message,
        "timestamp": now_str,
    }
    log_res = await logs.insert_one(log_doc)
    log_doc["_id"] = str(log_res.inserted_id)

    try:
        from app.api.routes.websocket import manager
        await manager.broadcast({"event_type": "NEW_LOG", "data": log_doc})
    except Exception as ws_err:
        print(f"[FIM WebSocket Log Error]: {ws_err}")

    # Run Correlation Rule Engine (fires T1565 alert + SMTP/Webhook for critical OS/auth files)
    triggered_rules = []
    suppress_generic = False
    try:
        log_obj = SimpleNamespace(
            agent_id=agent_id,
            event_id=9001,
            source="FIM Engine",
            level="Error",
            log_name="File Integrity Drift",
            message=drift_message,
            timestamp=now_str,
        )
        corr = await evaluate_correlation_rules(log_obj)
        triggered_rules = corr.get("triggered_rules", [])
        suppress_generic = bool(corr.get("suppress_generic_alert", False))
    except Exception as corr_err:
        print(f"[FIM Correlation Engine Error]: {corr_err}")

    # Create generic FIM alert + SMTP notification only when no Critical/High threshold=1 rule already fired
    if not suppress_generic:
        alerts = get_alert_collection()
        alert_doc = {
            "agent_id": agent_id,
            "alert_type": "FIM Drift",
            "severity": "High",
            "level": "Error",
            "source": "FIM_INTEGRITY",
            "event_id": 9001,
            "title": f"FIM Drift Detected: {file_path}",
            "log_name": "File Integrity Drift",
            "message": (
                f"SHA-256 mismatch on '{file_path}' (v{new_version}). "
                f"Expected {baseline_hash[:12]}..., got {file_hash[:12]}..."
            ),
            "mitre_id": "T1565",
            "mitre_tactic": "Impact",
            "acknowledged": False,
            "timestamp": now_str,
        }
        alert_res = await alerts.insert_one(alert_doc)
        alert_doc["_id"] = str(alert_res.inserted_id)

        try:
            from app.api.routes.websocket import manager
            await manager.broadcast({"event_type": "NEW_ALERT", "data": alert_doc})
        except Exception as ws_err:
            print(f"[FIM WebSocket Alert Error]: {ws_err}")

        try:
            schedule_alert_notification(alert_doc)
        except Exception as notify_err:
            print(f"[FIM Notify Error]: {notify_err}")

    return {
        "status": "drift_detected",
        "drift": True,
        "version": new_version,
        "correlated_rules": triggered_rules,
        "message": "Drift detected and alert triggered",
    }


@router.post("/restore")
async def restore_fim_baseline(payload: dict, admin=Depends(require_admin)):
    """Admin-only endpoint to queue exact byte-level baseline restoration."""
    agent_id = payload.get("agent_id")
    raw_path = payload.get("file_path")

    if not agent_id or not raw_path:
        raise HTTPException(status_code=400, detail="Missing agent_id or file_path")

    path_forward = normalize_path(raw_path)
    path_backward = path_forward.replace("/", "\\")
    now_str = utc_now_iso()
    db = get_database()

    existing = await db.fim_baselines.find_one(
        {
            "agent_id": agent_id,
            "file_path": {"$in": [path_forward, path_backward, raw_path]},
        }
    )
    if not existing:
        raise HTTPException(status_code=404, detail="Baseline record not found")

    if not existing.get("content_b64") and existing.get("content") is None:
        raise HTTPException(
            status_code=409,
            detail="No backup content stored for this baseline. Reset baselines and restart agent.",
        )

    await db.fim_baselines.update_one(
        {"_id": existing["_id"]},
        {
            "$set": {
                "drift": False,
                "status": "restore_required",
                "restore_attempts": 0,
                "updated_at": now_str,
                "timestamp": now_str,
            },
            "$unset": {"restore_error": ""},
        },
    )

    path_pattern = (
        re.escape(path_forward)
        if path_forward == path_backward
        else f"(?:{re.escape(path_forward)}|{re.escape(path_backward)})"
    )
    admin_name = admin.get("username", "admin")

    # Resolve only open drift/missing alerts belonging to this specific agent & file
    alerts = get_alert_collection()
    await alerts.update_many(
        {
            "agent_id": agent_id,
            "acknowledged": False,
            "$or": [
                {"source": "FIM_INTEGRITY", "title": {"$regex": path_pattern}},
                {"source": "FIM_INTEGRITY", "message": {"$regex": path_pattern}},
                {
                    "alert_type": "Correlation Alert",
                    "event_id": {"$in": [9001, 9003]},
                    "message": {"$regex": path_pattern},
                },
            ],
        },
        {
            "$set": {
                "acknowledged": True,
                "acknowledged_by": admin_name,
                "resolved_at": now_str,
            }
        },
    )

    logs = get_log_collection()
    log_doc = {
        "agent_id": agent_id,
        "event_id": 9002,
        "source": "FIM Engine",
        "level": "Information",
        "log_name": "Configuration Restore Initiated",
        "message": f"Admin '{admin_name}' issued restore command for: {path_forward}",
        "timestamp": now_str,
    }
    log_res = await logs.insert_one(log_doc)
    log_doc["_id"] = str(log_res.inserted_id)

    try:
        from app.api.routes.websocket import manager
        await manager.broadcast({"event_type": "NEW_LOG", "data": log_doc})
    except Exception:
        pass

    try:
        await record_audit_log(
            user=admin_name,
            action="FIM_RESTORE",
            resource=path_forward,
            details=f"Queued baseline restoration on agent {agent_id}",
        )
    except Exception as audit_err:
        print(f"[FIM Audit Error]: {audit_err}")

    return {"status": "success", "message": "Restore action queued successfully"}