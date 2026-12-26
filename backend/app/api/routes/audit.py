from fastapi import APIRouter, Depends, Query

from app.core.dependencies import require_admin
from app.services.audit_service import get_all_audit_logs, verify_audit_chain

router = APIRouter(prefix="/audit", tags=["Security Audit Trail"])


@router.get("/logs")
async def fetch_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    admin=Depends(require_admin),
):
    """Admin-only: Retrieve recorded administrative security audit logs."""
    logs = await get_all_audit_logs(limit=limit)
    return {"audit_logs": logs}


@router.get("/verify")
async def verify_audit_logs_integrity(admin=Depends(require_admin)):
    """Admin-only: Verify SHA-256 hash chain integrity across audit_logs."""
    return await verify_audit_chain()