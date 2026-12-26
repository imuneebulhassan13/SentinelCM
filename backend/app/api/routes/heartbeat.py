from fastapi import APIRouter, HTTPException

from app.schemas.heartbeat import HeartbeatRequest
from app.services.heartbeat_service import update_heartbeat

from fastapi import Depends
from app.api.agent_auth import verify_agent_api_key

router = APIRouter(
    prefix="/agents",
    tags=["Agents"],
)


@router.post("/heartbeat", dependencies=[Depends(verify_agent_api_key)])
async def heartbeat(data: HeartbeatRequest):

    success = await update_heartbeat(data.agent_id)

    if not success:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    return {
        "message": "Heartbeat received"
    }