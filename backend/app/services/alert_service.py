import hashlib
import os
import re
from datetime import datetime, timedelta, timezone

from app.api.routes.websocket import manager
from app.models.alert import get_alert_collection
from app.services.correlation_service import evaluate_correlation_rules, utc_iso
from app.services.notification_service import schedule_alert_notification

# Suppress noisy single-event OS warnings (Correlation Engine still evaluates ALL events)
INCLUDE_RAW_WARNINGS = os.getenv("ALERT_INCLUDE_RAW_WARNINGS", "false").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)

# Roll up identical open alerts within this window (seconds) into repeat_count
try:
    ALERT_DEDUP_WINDOW_SECONDS = max(0, int(os.getenv("ALERT_DEDUP_WINDOW_SECONDS", "300")))
except ValueError:
    ALERT_DEDUP_WINDOW_SECONDS = 300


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


def _build_dedup_key(agent_id: str, source: str, severity: str, event_id, message: str) -> str:
    src_low = source.lower()
    # Keep distinct FIM file tampering events separate
    if "fim" in src_low:
        norm_msg = re.sub(r"\s+", " ", message.strip()).lower()[:180]
        digest = hashlib.sha256(norm_msg.encode("utf-8", errors="ignore")).hexdigest()[:16]
        return f"{agent_id}|{source}|{severity}|fim:{digest}"

    if event_id is not None and str(event_id).strip() != "":
        return f"{agent_id}|{source}|{severity}|eid:{event_id}"

    # Normalize volatile numbers so repeated similar errors roll up cleanly
    norm_msg = re.sub(r"\s+", " ", message.strip()).lower()[:140]
    norm_msg = re.sub(r"\b\d+\b", "#", norm_msg)
    digest = hashlib.sha256(norm_msg.encode("utf-8", errors="ignore")).hexdigest()[:16]
    return f"{agent_id}|{source}|{severity}|msg:{digest}"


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
    source = str(getattr(log, "source", "") or "System")
    is_fim = "fim" in source.lower()

    if level_str == "WARNING":
        if not is_fim and not INCLUDE_RAW_WARNINGS:
            return bool(triggered_rules)
    elif level_str not in ["ERROR", "CRITICAL", "HIGH"]:
        return bool(triggered_rules)

    alerts = get_alert_collection()
    severity = "High" if level_str in ["ERROR", "CRITICAL", "HIGH"] else "Medium"
    message = str(getattr(log, "message", "") or "")
    agent_id = str(getattr(log, "agent_id", "") or "unknown")
    event_id = getattr(log, "event_id", None)
    level = str(getattr(log, "level", "Warning"))
    iso_timestamp = _normalize_timestamp_iso(getattr(log, "timestamp", None))

    now_dt = datetime.now(timezone.utc)
    now_iso = utc_iso(now_dt)
    dedup_key = _build_dedup_key(agent_id, source, severity, event_id, message)

    # 3. Cooldown deduplication: roll up repeat occurrences into the existing open/investigating alert
    if ALERT_DEDUP_WINDOW_SECONDS > 0:
        cutoff_iso = utc_iso(now_dt - timedelta(seconds=ALERT_DEDUP_WINDOW_SECONDS))
        existing = await alerts.find_one_and_update(
            {
                "dedup_key": dedup_key,
                "acknowledged": {"$ne": True},
                "status": {"$nin": ["resolved", "false_positive"]},
                "last_seen": {"$gte": cutoff_iso},
            },
            {
                "$inc": {"repeat_count": 1},
                "$set": {"last_seen": now_iso},
            },
        )
        if existing:
            return True

    alert = {
        "agent_id": agent_id,
        "alert_type": (
            "Network Threat"
            if "Network" in source
            else ("FIM Drift" if is_fim else "Log Event")
        ),
        "severity": severity,
        "title": f"{level} Event Detected ({source})",
        "message": message,
        "source": source,
        "event_id": event_id,
        "timestamp": iso_timestamp,
        "last_seen": now_iso,
        "dedup_key": dedup_key,
        "repeat_count": 1,
        "acknowledged": False,
        "status": "open",
        "assigned_to": None,
        "resolution_note": None,
        "triage_history": [],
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
        "last_seen": now_iso,
        "repeat_count": 1,
        "acknowledged": False,
        "status": "open",
        "assigned_to": None,
        "resolution_note": None,
        "triage_history": [],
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