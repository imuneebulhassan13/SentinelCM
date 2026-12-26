from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.api.routes.websocket import manager
from app.core.dependencies import get_current_user, require_admin
from app.services.archive_service import (
    get_scheduler_status,
    list_archives,
    resolve_archive_path,
    run_log_archive,
)
from app.services.audit_service import record_audit_log
from app.services.notification_service import get_notification_status, notify_alert

router = APIRouter(prefix="/system", tags=["System & Operations"])


class ArchiveRunRequest(BaseModel):
    retention_days: Optional[int] = Field(default=None, ge=0, le=3650)
    delete_from_db: bool = Field(default=True)
    max_records: int = Field(default=5000, ge=1, le=50000)


@router.get("/active-users")
async def get_active_frontend_users(user=Depends(get_current_user)):
    """Return all currently connected frontend users via authenticated WebSocket."""
    active_users = await manager.get_active_users()
    return {"users": active_users, "count": len(active_users)}


@router.get("/notifications/status")
async def notification_status(user=Depends(get_current_user)):
    return get_notification_status()


@router.post("/notifications/test")
async def send_test_notification(admin=Depends(require_admin)):
    admin_name = admin.get("username", "admin")
    test_alert = {
        "title": "Test SMTP & Webhook Notification",
        "severity": "High",
        "alert_type": "Correlation Alert",
        "source": "SentinelCM",
        "agent_id": "test-console",
        "rule_name": "Manual Notification Test",
        "mitre_id": "T1059",
        "mitre_tactic": "Execution",
        "matched_count": 1,
        "window_seconds": 60,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "message": f"Verification alert triggered manually by admin '{admin_name}'.",
    }
    result = await notify_alert(test_alert, bypass_cooldown=True)
    await record_audit_log(
        user=admin_name,
        action="NOTIFICATION_TEST",
        resource="smtp/webhook",
        details=f"Test notification delivered={result.get('delivered')}",
    )
    return result


@router.get("/archives")
async def get_archives(user=Depends(get_current_user)):
    return {
        "scheduler": get_scheduler_status(),
        "archives": list_archives(),
    }


@router.post("/archives/run")
async def trigger_archive(
    body: ArchiveRunRequest = ArchiveRunRequest(),
    admin=Depends(require_admin),
):
    admin_name = admin.get("username", "admin")
    result = await run_log_archive(
        retention_days=body.retention_days,
        delete_from_db=body.delete_from_db,
        max_records=body.max_records,
    )
    await record_audit_log(
        user=admin_name,
        action="LOG_ARCHIVE_RUN",
        resource=result.get("filename") or "none",
        details=(
            f"archived={result.get('archived_count')}, "
            f"deleted={result.get('deleted_count')}, "
            f"retention_days={result.get('retention_days')}"
        ),
    )
    return result


@router.get("/archives/{filename}/download")
async def download_archive(filename: str, admin=Depends(require_admin)):
    file_path = resolve_archive_path(filename)
    if file_path is None:
        raise HTTPException(status_code=404, detail="Archive file not found")
    return FileResponse(
        path=str(file_path),
        media_type="application/gzip",
        filename=file_path.name,
    )