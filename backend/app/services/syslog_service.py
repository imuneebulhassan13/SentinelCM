import asyncio
import os
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from types import SimpleNamespace

from app.api.routes.websocket import manager
from app.core.logger import logger
from app.models.log import get_log_collection
from app.services.alert_service import create_alert_from_log

SYSLOG_HOST = "0.0.0.0"
SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "5140"))
PRI_PATTERN = re.compile(r"^<(\d+)>")
MAX_SYSLOG_BYTES = 8192
MAX_PACKETS_PER_SEC_PER_IP = 100


def _parse_syslog_level(raw_message: str) -> str:
    match = PRI_PATTERN.match(raw_message.strip())
    if not match:
        return "Information"
    severity_code = int(match.group(1)) % 8
    if severity_code <= 3:  # Emergency, Alert, Critical, Error
        return "Error"
    if severity_code == 4:  # Warning
        return "Warning"
    return "Information"    # Notice, Info, Debug


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, loop: asyncio.AbstractEventLoop):
        self.loop = loop
        self._rate_buckets = defaultdict(deque)

    def _allow_packet(self, ip: str) -> bool:
        now = time.monotonic()
        bucket = self._rate_buckets[ip]
        cutoff = now - 1.0
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= MAX_PACKETS_PER_SEC_PER_IP:
            return False
        bucket.append(now)
        if len(self._rate_buckets) > 1024:
            stale = [k for k, v in self._rate_buckets.items() if not v or v[-1] < cutoff]
            for k in stale:
                self._rate_buckets.pop(k, None)
        return True

    def datagram_received(self, data: bytes, addr):
        try:
            if not self._allow_packet(addr[0]):
                return
            if len(data) > MAX_SYSLOG_BYTES:
                data = data[:MAX_SYSLOG_BYTES]
            raw_message = data.decode("utf-8", errors="replace").strip()
            if not raw_message:
                return
            self.loop.create_task(self._store_and_broadcast(raw_message, addr))
        except Exception as exc:
            logger.error(f"[Syslog Parse Error] {exc}")

    async def _store_and_broadcast(self, raw_message: str, addr):
        try:
            sender_ip, sender_port = addr[0], addr[1]
            level = _parse_syslog_level(raw_message)
            clean_msg = PRI_PATTERN.sub("", raw_message).strip()
            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

            log_doc = {
                "agent_id": sender_ip,
                "event_id": SYSLOG_PORT,
                "source": "Network",
                "level": level,
                "log_name": f"Syslog ({sender_ip})",
                "message": clean_msg,
                "timestamp": now_str,
            }

            logs_col = get_log_collection()
            result = await logs_col.insert_one(log_doc)
            log_doc["_id"] = str(result.inserted_id)

            try:
                await manager.broadcast({"event_type": "NEW_LOG", "data": log_doc})
            except Exception as ws_err:
                logger.error(f"[Syslog WebSocket Error] {ws_err}")

            try:
                await create_alert_from_log(SimpleNamespace(**log_doc))
            except Exception as alert_err:
                logger.error(f"[Syslog Alert/Rule Error] {alert_err}")

            logger.info(f"[Syslog] Ingested {level} packet from {sender_ip}:{sender_port}")
        except Exception as exc:
            logger.error(f"[Syslog DB Error] {exc}")


async def start_syslog_server():
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: SyslogUDPProtocol(loop),
        local_addr=(SYSLOG_HOST, SYSLOG_PORT),
    )
    logger.info(f"UDP Syslog Server listening on {SYSLOG_HOST}:{SYSLOG_PORT}")
    return transport