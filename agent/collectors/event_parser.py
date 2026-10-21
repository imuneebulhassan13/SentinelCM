from datetime import datetime, timezone

EVENT_LEVELS = {
    1: "Error",
    2: "Warning",
    4: "Information",
}


def parse_event(event, agent_id, log_name):
    """
    Convert a raw Windows Event Log record
    into SentinelCM standardized log format with strict UTC timezone ISO strings.
    """

    event_type = getattr(event, "EventType", None)

    level = EVENT_LEVELS.get(
        event_type,
        "Information"
    )

    message_parts = getattr(
        event,
        "StringInserts",
        None
    )

    if message_parts:
        message = " ".join(
            str(part) for part in message_parts if part
        )
    else:
        message = ""

    raw_timestamp = getattr(
        event,
        "TimeGenerated",
        None
    )

    # Convert native Windows timestamp cleanly to UTC with explicit ISO 'Z' suffix
    try:
        if raw_timestamp and hasattr(raw_timestamp, "astimezone"):
            dt = raw_timestamp.astimezone(timezone.utc)
            iso_timestamp = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        elif raw_timestamp and hasattr(raw_timestamp, "isoformat"):
            # If pywin32 datetime has no tzinfo attached
            dt = datetime.fromisoformat(str(raw_timestamp)).replace(tzinfo=timezone.utc)
            iso_timestamp = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        else:
            iso_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    except Exception:
        iso_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    return {
        "agent_id": agent_id,
        "event_id": int(event.EventID),
        "source": "Windows",
        "level": level,
        "log_name": log_name,
        "message": message[:300] if message else f"{log_name} Event {event.EventID}",
        "timestamp": iso_timestamp,
    }