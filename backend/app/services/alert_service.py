from datetime import datetime, timezone
from app.api.routes.websocket import manager
from app.models.alert import get_alert_collection

async def create_alert_from_log(log):
    level_str = str(log.level).upper()
    
    # Generate alerts for Error, Critical, High, and Network Warnings
    if level_str not in ["ERROR", "CRITICAL", "HIGH", "WARNING"]:
        return False

    alerts = get_alert_collection()
    severity = "High" if level_str in ["ERROR", "CRITICAL", "HIGH"] else "Medium"

    dt_timestamp = log.timestamp
    if isinstance(dt_timestamp, datetime) and dt_timestamp.tzinfo is None:
        dt_timestamp = dt_timestamp.replace(tzinfo=timezone.utc)

    alert = {
        "agent_id": log.agent_id,
        "alert_type": "Network Threat" if "Network" in str(log.source) else ("FIM Drift" if "FIM" in str(log.source) else "Log Event"),
        "severity": severity,
        "title": f"{log.level} Event Detected ({log.source})",
        "message": log.message,
        "source": log.source,
        "event_id": log.event_id,
        "timestamp": dt_timestamp,
        "acknowledged": False,
    }

    inserted = await alerts.insert_one(alert)

    # Real-time WebSocket Broadcast
    try:
        await manager.broadcast({
            "event_type": "NEW_ALERT",
            "data": {
                "_id": str(inserted.inserted_id),
                "agent_id": log.agent_id,
                "severity": severity,
                "title": alert["title"],
                "message": log.message,
                "source": log.source,
                "timestamp": dt_timestamp.isoformat(),
                "acknowledged": False,
            }
        })
    except Exception as e:
        print(f"[Alert WS Error] {e}")

    return True