import asyncio
from datetime import datetime, timedelta, timezone

from app.core.logger import logger
from app.models.agent import get_agent_collection

OFFLINE_TIMEOUT_SECONDS = 60
CHECK_INTERVAL_SECONDS = 15


def _parse_utc_timestamp(value):
    """Parse datetime or ISO-8601 string into timezone-aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, str):
        raw = value.strip().replace(" ", "T")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


async def monitor_agents():
    logger.info(
        f"Agent offline monitor started (timeout={OFFLINE_TIMEOUT_SECONDS}s, interval={CHECK_INTERVAL_SECONDS}s)."
    )
    while True:
        try:
            agents_col = get_agent_collection()
            threshold = datetime.now(timezone.utc) - timedelta(seconds=OFFLINE_TIMEOUT_SECONDS)

            active_agents = await agents_col.find({"status": {"$ne": "offline"}}).to_list(length=1000)
            offline_ids = []

            for ag in active_agents:
                parsed_dates = [
                    _parse_utc_timestamp(ag.get(field))
                    for field in ("last_heartbeat", "last_seen", "updated_at", "timestamp")
                ]
                valid_dates = [dt for dt in parsed_dates if dt is not None]
                last_dt = max(valid_dates) if valid_dates else None

                if last_dt is None or last_dt < threshold:
                    offline_ids.append(ag["_id"])

            if offline_ids:
                result = await agents_col.update_many(
                    {"_id": {"$in": offline_ids}},
                    {"$set": {"status": "offline"}},
                )
                if result.modified_count > 0:
                    logger.info(f"{result.modified_count} agent(s) marked offline.")

        except asyncio.CancelledError:
            logger.info("Agent offline monitor stopped.")
            raise
        except Exception as e:
            logger.error(f"Agent offline monitor error: {e}")

        await asyncio.sleep(CHECK_INTERVAL_SECONDS)