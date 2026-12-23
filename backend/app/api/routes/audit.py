from fastapi import APIRouter, Depends

from app.core.dependencies import require_admin
from app.services.audit_service import get_all_audit_logs

router = APIRouter(prefix="/audit", tags=["Security Audit Trail"])


@router.get("/logs")
async def fetch_audit_logs(admin=Depends(require_admin)):
    """Admin-only: Retrieve all recorded administrative security audit logs."""
    logs = await get_all_audit_logs()
    return {"audit_logs": logs}