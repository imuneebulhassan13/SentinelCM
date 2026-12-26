import os
from datetime import datetime, timezone
from types import SimpleNamespace

from app.api.routes.websocket import manager
from app.models.agent import get_agent_collection
from app.services.alert_service import create_alert_from_log
from app.services.audit_service import record_audit_log


def normalize_path(path: str) -> str:
    if not path:
        return ""
    return os.path.normpath(path).replace("\\", "/")


def get_collections():
    agent_col = get_agent_collection()
    db = agent_col.database
    return db["fim_baselines"], db["logs"], db["alerts"]


async def get_all_baselines():
    fim_col, _, _ = get_collections()
    cursor = fim_col.find({})
    baselines = await cursor.to_list(length=200)

    for b in baselines:
        b["_id"] = str(b["_id"])
        b["file_path"] = normalize_path(b.get("file_path", ""))
        if b.get("restore_pending"):
            b["status"] = "Restore Pending"
        else:
            b["status"] = "Drift Detected" if b.get("drift") else "In Sync"

    return baselines


async def _insert_and_broadcast_log(logs_col, log_entry: dict):
    log_doc = dict(log_entry)
    res = await logs_col.insert_one(log_doc)
    ws_data = {**log_entry, "_id": str(res.inserted_id)}
    try:
        await manager.broadcast({"event_type": "NEW_LOG", "data": ws_data})
    except Exception:
        pass
    return res.inserted_id


async def process_fim_check(agent_id: str, raw_file_path: str, current_hash: str):
    file_path = normalize_path(raw_file_path)
    fim_col, logs_col, _ = get_collections()
    now_str = datetime.now(timezone.utc).isoformat()

    existing = await fim_col.find_one({"agent_id": agent_id, "file_path": file_path})

    if not existing:
        doc = {
            "agent_id": agent_id,
            "file_path": file_path,
            "baseline_hash": current_hash,
            "hash": current_hash,
            "current_hash": current_hash,
            "version": 1,
            "drift": False,
            "restore_pending": False,
            "status": "In Sync",
            "created_at": now_str,
            "updated_at": now_str,
        }
        await fim_col.insert_one(doc)
        return {"status": "Baseline Created", "version": 1, "drift": False}

    target_hash = existing.get("baseline_hash") or existing.get("hash")

    if existing.get("restore_pending"):
        if current_hash == target_hash:
            await fim_col.update_one(
                {"_id": existing["_id"]},
                {
                    "$set": {
                        "hash": target_hash,
                        "current_hash": target_hash,
                        "baseline_hash": target_hash,
                        "drift": False,
                        "restore_pending": False,
                        "status": "In Sync",
                        "updated_at": now_str,
                    }
                },
            )
            await _insert_and_broadcast_log(
                logs_col,
                {
                    "agent_id": agent_id,
                    "event_id": 9002,
                    "log_name": "File Baseline Restored",
                    "message": f"Monitored file '{file_path}' verified restored to baseline hash.",
                    "level": "Information",
                    "source": "FIM Engine",
                    "timestamp": now_str,
                },
            )
            return {"status": "In Sync", "version": existing.get("version", 1), "drift": False}

        return {
            "status": "Restore Pending",
            "drift": True,
            "action": "restore_required",
            "target_hash": target_hash,
        }

    if current_hash == target_hash:
        await fim_col.update_one(
            {"_id": existing["_id"]},
            {
                "$set": {
                    "hash": current_hash,
                    "current_hash": current_hash,
                    "baseline_hash": current_hash,
                    "drift": False,
                    "status": "In Sync",
                    "updated_at": now_str,
                }
            },
        )
        return {"status": "In Sync", "version": existing.get("version", 1), "drift": False}

    already_drifted = existing.get("drift", False)
    new_version = existing.get("version", 1) + (0 if already_drifted else 1)

    await fim_col.update_one(
        {"_id": existing["_id"]},
        {
            "$set": {
                "hash": current_hash,
                "current_hash": current_hash,
                "version": new_version,
                "drift": True,
                "status": "Drift Detected",
                "updated_at": now_str,
            }
        },
    )

    if not already_drifted:
        log_entry = {
            "agent_id": agent_id,
            "event_id": 9001,
            "log_name": "File Integrity Drift Detected",
            "message": f"Unauthorized modification detected in monitored file: '{file_path}'.",
            "level": "Error",
            "source": "FIM Engine",
            "timestamp": now_str,
        }
        await _insert_and_broadcast_log(logs_col, log_entry)
        await create_alert_from_log(SimpleNamespace(**log_entry))

    return {"status": "Drift Detected", "version": new_version, "drift": True}


async def restore_baseline_service(
    agent_id: str,
    raw_file_path: str,
    actor: str = "Administrator",
):
    path_norm = normalize_path(raw_file_path)
    path_forward = raw_file_path.replace("\\", "/")
    path_backward = raw_file_path.replace("/", "\\")

    fim_col, logs_col, _ = get_collections()
    now_str = datetime.now(timezone.utc).isoformat()

    existing = await fim_col.find_one(
        {
            "agent_id": agent_id,
            "file_path": {"$in": [path_norm, path_forward, path_backward, raw_file_path]},
        }
    )

    if not existing:
        await record_audit_log(
            user=actor,
            action="FIM_RESTORE",
            resource=raw_file_path,
            details=f"Restore failed (baseline not found) for agent '{agent_id}' path '{raw_file_path}'",
            status="FAILED",
        )
        return {"error": "Baseline record not found"}

    await fim_col.update_one(
        {"_id": existing["_id"]},
        {
            "$set": {
                "restore_pending": True,
                "status": "Restore Pending",
                "updated_at": now_str,
            }
        },
    )

    await record_audit_log(
        user=actor,
        action="FIM_RESTORE",
        resource=raw_file_path,
        details=f"Triggered baseline restoration on agent '{agent_id}' for file: {raw_file_path}",
        status="SUCCESS",
    )

    await _insert_and_broadcast_log(
        logs_col,
        {
            "agent_id": agent_id,
            "event_id": 9002,
            "log_name": "Configuration Restore Initiated",
            "message": f"{actor} issued restore command for file '{raw_file_path}'.",
            "level": "Information",
            "source": "FIM Engine",
            "timestamp": now_str,
        },
    )

    return {"status": "Restore Command Queued", "file_path": raw_file_path}