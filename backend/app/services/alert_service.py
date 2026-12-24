from datetime import datetime

from app.api.routes.websocket import manager
from app.models.alert import get_alert_collection
from app.services.correlation_service import evaluate_correlation_rules, utc_iso
from app.services.notification_service import schedule_alert_notification


def _normalize_timestamp_iso(raw_ts) -> str:
    if isinstance(raw_ts, datetime):
        return utc_iso(raw_ts)
    if isinstance(raw_ts, str) and raw_ts.strip():
        try:
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            return utc_iso(dt)
        except Exception:
            pass
    return utc_iso()


async def create_alert_from_log(log):
    # 1. Run Sliding-Window Correlation Rule Engine on EVERY event (even Info/Warning)
    triggered_rules = []
    suppress_generic = False
    try:
        corr = await evaluate_correlation_rules(log)
        triggered_rules = corr.get("triggered_rules", [])
        suppress_generic = bool(corr.get("suppress_generic_alert", False))
    except Exception as corr_err:
        print(f"[Correlation Engine Error]: {corr_err}")

    # Avoid duplicate generic card/email when a threshold=1 High/Critical rule already fired
    if suppress_generic:
        return True

    # 2. Standard single-event alerting
    level_str = str(getattr(log, "level", "")).upper()
    if level_str not in ["ERROR", "CRITICAL", "HIGH", "WARNING"]:
        return bool(triggered_rules)

    alerts = get_alert_collection()
    severity = "High" if level_str in ["ERROR", "CRITICAL", "HIGH"] else "Medium"
    source = str(getattr(log, "source", "") or "System")
    message = str(getattr(log, "message", "") or "")
    agent_id = str(getattr(log, "agent_id", "") or "unknown")
    event_id = getattr(log, "event_id", None)
    level = str(getattr(log, "level", "Warning"))
    iso_timestamp = _normalize_timestamp_iso(getattr(log, "timestamp", None))

    alert = {
        "agent_id": agent_id,
        "alert_type": (
            "Network Threat"
            if "Network" in source
            else ("FIM Drift" if "FIM" in source else "Log Event")
        ),
        "severity": severity,
        "title": f"{level} Event Detected ({source})",
        "message": message,
        "source": source,
        "event_id": event_id,
        "timestamp": iso_timestamp,
        "acknowledged": False,
    }

    inserted = await alerts.insert_one(alert)

    ws_payload = {
        "_id": str(inserted.inserted_id),
        "agent_id": agent_id,
        "alert_type": alert["alert_type"],
        "severity": severity,
        "title": alert["title"],
        "message": message,
        "source": source,
        "event_id": event_id,
        "timestamp": iso_timestamp,
        "acknowledged": False,
    }

    try:
        await manager.broadcast({"event_type": "NEW_ALERT", "data": ws_payload})
    except Exception as e:
        print(f"[Alert WS Error] {e}")

    # Non-blocking SMTP / Webhook dispatch (High/Critical only, with cooldown)
    try:
        schedule_alert_notification(ws_payload)
    except Exception as notify_err:
        print(f"[Alert Notify Error] {notify_err}")

    return True