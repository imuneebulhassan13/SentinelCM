from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException
from app.models.log import get_log_collection
from app.models.alert import get_alert_collection
from app.db.database import get_database

router = APIRouter(prefix="/fim", tags=["FIM"])

@router.post("/restore")
async def restore_fim_baseline(payload: dict):
    agent_id = payload.get("agent_id")
    file_path = payload.get("file_path")

    if not agent_id or not file_path:
        raise HTTPException(status_code=400, detail="Missing agent_id or file_path")

    db = get_database()
    
    # 1. Update baseline state in database
    await db.fim_baselines.update_one(
        {"agent_id": agent_id, "file_path": file_path},
        {"$set": {"drift": False, "status": "restore_required", "updated_at": datetime.now(timezone.utc)}}
    )

    # 2. Mark existing FIM alerts for this file as Acknowledged/Resolved (Do NOT delete)
    alerts = get_alert_collection()
    await alerts.update_many(
        {"agent_id": agent_id, "source": "FIM_INTEGRITY"},
        {"$set": {"acknowledged": True, "resolved_at": datetime.now(timezone.utc)}}
    )

    # 3. Create persistent Audit Trail Log
    logs = get_log_collection()
    await logs.insert_one({
        "agent_id": agent_id,
        "event_id": 9002,
        "source": "FIM Engine",
        "level": "Information",
        "log_name": "Configuration Restore Initiated",
        "message": f"Administrator issued restore command for: {file_path}",
        "timestamp": datetime.now(timezone.utc)
    })

    return {"status": "success", "message": "Restore action queued successfully"}