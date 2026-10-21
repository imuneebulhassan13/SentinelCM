import hashlib
from datetime import datetime, timezone
from app.api.routes.websocket import manager
from app.models.log import get_log_collection
from app.services.alert_service import create_alert_from_log


def create_event_hash(log):
    # Ensure isoformat string is properly parsed
    ts_str = log.timestamp.isoformat() if hasattr(log.timestamp, "isoformat") else str(log.timestamp)
    raw_data = (
        f"{log.agent_id}|"
        f"{log.log_name}|"
        f"{log.event_id}|"
        f"{log.source}|"
        f"{log.level}|"
        f"{log.message}|"
        f"{ts_str}"
    )
    return hashlib.sha256(raw_data.encode("utf-8")).hexdigest()


async def save_log(log):
    logs = get_log_collection()

    event_hash = create_event_hash(log)

    # Convert naive datetime to timezone-aware UTC datetime
    dt_timestamp = log.timestamp
    if isinstance(dt_timestamp, datetime) and dt_timestamp.tzinfo is None:
        dt_timestamp = dt_timestamp.replace(tzinfo=timezone.utc)
    elif not isinstance(dt_timestamp, datetime):
        dt_timestamp = datetime.now(timezone.utc)

    # Deduplication check: only skip exact duplicates if received within same millisecond
    existing_log = await logs.find_one({"event_hash": event_hash})
    if existing_log:
        return False

    document = {
        "agent_id": log.agent_id,
        "event_id": log.event_id,
        "source": log.source,
        "level": log.level,
        "log_name": log.log_name,
        "message": log.message,
        "timestamp": dt_timestamp,
        "event_hash": event_hash,
    }

    inserted_result = await logs.insert_one(document)

    # Attach generated ID for seamless frontend mapping
    document["_id"] = str(inserted_result.inserted_id)

    # Generate alert if log is security relevant
    await create_alert_from_log(log)

    # Broadcast via WebSocket for real-time Live Logs UI
    try:
        iso_time = dt_timestamp.isoformat()
        await manager.broadcast(
            {
                "event_type": "NEW_LOG",
                "data": {
                    "_id": str(inserted_result.inserted_id),
                    "agent_id": log.agent_id,
                    "source": log.source,
                    "level": log.level,
                    "event_id": log.event_id,
                    "message": log.message,
                    "log_name": log.log_name,
                    "timestamp": iso_time,
                },
            }
        )
    except Exception as e:
        print(f"[WebSocket Push Error] {e}")

    return True