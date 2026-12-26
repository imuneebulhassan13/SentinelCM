from datetime import datetime, timezone
from typing import Optional
import uuid

from fastapi import Depends
from app.api.agent_auth import verify_agent_api_key
from fastapi import APIRouter, Depends, HTTPException, Header
from pydantic import BaseModel

from app.core.dependencies import get_current_user
from app.models.agent import get_agent_collection
from app.services.threat_score_service import (
    compute_agent_threat_profile,
    compute_fleet_threat_scores,
)

router = APIRouter(prefix="/agents", tags=["Agents"])


def _is_valid_agent_id(value: Optional[str]) -> bool:
    if not value:
        return False
    cleaned = str(value).strip()
    return bool(cleaned) and cleaned.upper() not in {"UNREGISTERED", "UNKNOWN"}


def _is_valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except (ValueError, TypeError):
        return False


def _to_iso_utc(value) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    if value:
        return str(value)
    return datetime.now(timezone.utc).isoformat()


def _latest_timestamp(ag: dict) -> str:
    candidates = []
    for key in ("last_heartbeat", "last_seen", "updated_at", "timestamp"):
        val = ag.get(key)
        if not val:
            continue
        if isinstance(val, datetime):
            dt = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
            candidates.append(dt)
        elif isinstance(val, str):
            raw = val.strip().replace(" ", "T")
            if raw.endswith("Z"):
                raw = raw[:-1] + "+00:00"
            try:
                dt = datetime.fromisoformat(raw)
                candidates.append(dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc))
            except ValueError:
                continue
    if candidates:
        return max(candidates).isoformat()
    return datetime.now(timezone.utc).isoformat()


class RegisterAgentRequest(BaseModel):
    agent_id: Optional[str] = None
    hostname: Optional[str] = "Windows-Host"
    ip_address: Optional[str] = "127.0.0.1"
    os: Optional[str] = None
    operating_system: Optional[str] = None
    agent_version: Optional[str] = "1.0.0"


class HeartbeatRequest(BaseModel):
    agent_id: str
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    os: Optional[str] = None
    operating_system: Optional[str] = None


@router.get("/")
@router.get("")
async def get_all_agents(
    x_user_role: Optional[str] = Header(None),
    user=Depends(get_current_user),
):
    """Retrieve all registered endpoint agents enriched with dynamic threat scores."""
    agents_col = get_agent_collection()
    agents = await agents_col.find({}).to_list(length=100)

    agent_ids = [str(ag.get("agent_id", "")) for ag in agents if ag.get("agent_id")]
    threat_data = await compute_fleet_threat_scores(agent_ids)
    profiles = threat_data["profiles"]

    formatted_agents = []
    for ag in agents:
        aid = ag.get("agent_id", "Unknown")
        profile = profiles.get(
            aid,
            {"threat_score": 0, "risk_level": "Low", "score_breakdown": {}},
        )
        formatted_agents.append({
            "_id": str(ag.get("_id", "")),
            "agent_id": aid,
            "hostname": ag.get("hostname") or ag.get("host") or "Windows-Host",
            "ip_address": ag.get("ip_address") or ag.get("ip") or "127.0.0.1",
            "os": ag.get("os") or ag.get("operating_system") or "Windows",
            "agent_version": ag.get("agent_version", "1.0.0"),
            "status": ag.get("status", "offline"),
            "last_heartbeat": _latest_timestamp(ag),
            "threat_score": profile["threat_score"],
            "risk_level": profile["risk_level"],
            "score_breakdown": profile["score_breakdown"],
        })

    return {"agents": formatted_agents, "fleet_risk": threat_data["fleet"]}


@router.post("/register", dependencies=[Depends(verify_agent_api_key)])
async def register_agent(payload: RegisterAgentRequest):
    """Register a new endpoint agent or re-sync existing agent metadata."""
    agents_col = get_agent_collection()
    now_str = datetime.now(timezone.utc).isoformat()
    os_name = payload.operating_system or payload.os or "Windows"
    hostname = (payload.hostname or "Windows-Host").strip()
    incoming_id = (payload.agent_id or "").strip()

    existing_agent = None
    if _is_valid_agent_id(incoming_id):
        existing_agent = await agents_col.find_one({"agent_id": incoming_id})

    if not existing_agent and hostname and hostname != "Windows-Host":
        existing_agent = await agents_col.find_one({"hostname": hostname})

    if existing_agent:
        await agents_col.update_one(
            {"_id": existing_agent["_id"]},
            {
                "$set": {
                    "hostname": hostname,
                    "ip_address": payload.ip_address or existing_agent.get("ip_address", "127.0.0.1"),
                    "os": os_name,
                    "agent_version": payload.agent_version or existing_agent.get("agent_version", "1.0.0"),
                    "status": "online",
                    "last_heartbeat": now_str,
                    "last_seen": now_str,
                }
            },
        )
        return {
            "agent_id": existing_agent["agent_id"],
            "message": "Agent re-registered successfully",
        }

    new_agent_id = (
        incoming_id
        if (_is_valid_agent_id(incoming_id) and _is_valid_uuid(incoming_id))
        else str(uuid.uuid4())
    )

    agent_doc = {
        "agent_id": new_agent_id,
        "hostname": hostname,
        "ip_address": payload.ip_address or "127.0.0.1",
        "os": os_name,
        "agent_version": payload.agent_version or "1.0.0",
        "status": "online",
        "registered_at": now_str,
        "last_heartbeat": now_str,
        "last_seen": now_str,
    }

    await agents_col.insert_one(agent_doc)
    return {"agent_id": new_agent_id, "message": "Agent registered successfully"}


@router.post("/heartbeat", dependencies=[Depends(verify_agent_api_key)])
async def receive_heartbeat(payload: HeartbeatRequest):
    """Receive heartbeat from a registered agent. Rejects unregistered IDs so the agent re-registers."""
    agent_id = (payload.agent_id or "").strip()
    if not _is_valid_agent_id(agent_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid or unregistered agent_id. Register via /agents/register first.",
        )

    agents_col = get_agent_collection()
    now_str = datetime.now(timezone.utc).isoformat()

    update_fields = {
        "status": "online",
        "last_heartbeat": now_str,
        "last_seen": now_str,
    }
    if payload.hostname and payload.hostname != "Windows-Host":
        update_fields["hostname"] = payload.hostname
    if payload.ip_address and payload.ip_address != "127.0.0.1":
        update_fields["ip_address"] = payload.ip_address
    os_name = payload.operating_system or payload.os
    if os_name and os_name != "Windows":
        update_fields["os"] = os_name

    res = await agents_col.update_one(
        {"agent_id": agent_id},
        {"$set": update_fields},
    )

    if res.matched_count == 0:
        raise HTTPException(
            status_code=404,
            detail="Agent not found. Please re-register via /agents/register.",
        )

    return {"message": "Heartbeat received", "timestamp": now_str}


@router.get("/{agent_id}")
async def get_agent_by_id(agent_id: str, user=Depends(get_current_user)):
    """Get details for a specific agent by UUID including its live threat score."""
    agents_col = get_agent_collection()
    agent = await agents_col.find_one({"agent_id": agent_id})

    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    profile = await compute_agent_threat_profile(agent_id)
    agent["_id"] = str(agent["_id"])
    agent["last_heartbeat"] = _to_iso_utc(
        agent.get("last_heartbeat")
        or agent.get("last_seen")
        or agent.get("updated_at")
        or agent.get("timestamp")
    )
    agent["threat_score"] = profile["threat_score"]
    agent["risk_level"] = profile["risk_level"]
    agent["score_breakdown"] = profile["score_breakdown"]
    return agent