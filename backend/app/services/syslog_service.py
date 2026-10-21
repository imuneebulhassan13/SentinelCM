import asyncio
from datetime import datetime, timezone
from app.services.log_service import save_log
from app.schemas.log import LogCreate

SYSLOG_HOST = "0.0.0.0"
SYSLOG_PORT = 5140


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    def datagram_received(self, data: bytes, addr: tuple):
        try:
            message = data.decode("utf-8", errors="ignore").strip()
            client_ip = addr[0]

            msg_lower = message.lower()
            if any(k in msg_lower for k in ["error", "failed", "critical", "denied"]):
                level = "Error"
            elif any(k in msg_lower for k in ["warning", "warn"]):
                level = "Warning"
            else:
                level = "Information"

            standard_log = LogCreate(
                agent_id=f"Network-{client_ip}",
                event_id=514,
                source="Network",
                level=level,
                log_name="Syslog Event",
                message=f"[{client_ip}] {message}",
                timestamp=datetime.now(timezone.utc)
            )

            # Fire and forget async log saving
            asyncio.create_task(save_log(standard_log))
            print(f"✅ [Syslog Packet Ingested] {client_ip}: {message[:60]}")

        except Exception as e:
            print(f"❌ [Syslog Error] Failed to process packet: {e}")


async def start_syslog_server():
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: SyslogUDPProtocol(),
        local_addr=(SYSLOG_HOST, SYSLOG_PORT)
    )
    print(f"🚀 Syslog UDP Server listening on {SYSLOG_HOST}:{SYSLOG_PORT}")
    return transport