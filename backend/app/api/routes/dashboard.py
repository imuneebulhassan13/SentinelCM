from fastapi import APIRouter, Depends

from app.core.dependencies import get_current_user
from app.models.agent import get_agent_collection
from app.models.log import get_log_collection
from app.services.threat_score_service import compute_fleet_threat_scores

router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"],
)


@router.get("/summary")
async def dashboard_summary(
    current_user=Depends(get_current_user),
):
    agents = get_agent_collection()
    logs = get_log_collection()

    total_agents = await agents.count_documents({})
    online_agents = await agents.count_documents({"status": "online"})
    offline_agents = await agents.count_documents({"status": "offline"})

    total_logs = await logs.count_documents({})
    error_logs = await logs.count_documents({"level": "Error"})
    warning_logs = await logs.count_documents({"level": "Warning"})
    information_logs = await logs.count_documents({"level": "Information"})

    agent_docs = await agents.find(
        {}, {"agent_id": 1, "hostname": 1, "ip_address": 1, "os": 1, "operating_system": 1, "status": 1}
    ).to_list(length=200)
    agent_ids = [str(a.get("agent_id", "")) for a in agent_docs if a.get("agent_id")]
    threat_data = await compute_fleet_threat_scores(agent_ids)
    profiles = threat_data["profiles"]

    ranked_agents = []
    for ag in agent_docs:
        aid = str(ag.get("agent_id", ""))
        if not aid:
            continue
        p = profiles.get(aid, {"threat_score": 0, "risk_level": "Low"})
        ranked_agents.append({
            "agent_id": aid,
            "hostname": ag.get("hostname") or "Unknown",
            "ip_address": ag.get("ip_address") or "N/A",
            "os": ag.get("os") or ag.get("operating_system") or "Unknown",
            "status": ag.get("status", "offline"),
            "threat_score": p["threat_score"],
            "risk_level": p["risk_level"],
        })
    ranked_agents.sort(key=lambda item: item["threat_score"], reverse=True)

    return {
        "agents": {
            "total": total_agents,
            "online": online_agents,
            "offline": offline_agents,
        },
        "logs": {
            "total": total_logs,
            "error": error_logs,
            "warning": warning_logs,
            "information": information_logs,
        },
        "security": {
            **threat_data["fleet"],
            "top_risk_agents": ranked_agents[:5],
        },
    }