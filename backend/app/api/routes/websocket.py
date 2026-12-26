import asyncio
from datetime import datetime, timezone
from typing import Dict, List, Optional
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from app.core.dependencies import get_user_from_token

router = APIRouter(tags=["WebSocket Real-Time Stream"])


class ConnectionManager:
    def __init__(self):
        self.active_connections: List[Dict[str, object]] = []
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket, user: Optional[dict] = None):
        await websocket.accept()
        client_ip = websocket.client.host if websocket.client else "unknown"
        now_iso = datetime.now(timezone.utc).isoformat()
        async with self._lock:
            self.active_connections.append(
                {
                    "ws": websocket,
                    "user": user,
                    "ip": client_ip,
                    "connected_at": now_iso,
                }
            )
        await self.broadcast_presence()

    async def disconnect(self, websocket: WebSocket):
        removed = False
        async with self._lock:
            before = len(self.active_connections)
            self.active_connections = [
                entry for entry in self.active_connections if entry["ws"] is not websocket
            ]
            removed = len(self.active_connections) != before
        if removed:
            await self.broadcast_presence()

    def get_active_users_sync(self) -> List[Dict[str, object]]:
        """Deduplicate multiple browser tabs per user and return live presence list."""
        grouped: Dict[str, Dict[str, object]] = {}
        for entry in self.active_connections:
            user = entry.get("user")
            if not isinstance(user, dict):
                continue
            username = user.get("username") or "unknown"
            ip = str(entry.get("ip") or "unknown")
            connected_at = str(entry.get("connected_at") or "")
            if username not in grouped:
                grouped[username] = {
                    "username": username,
                    "role": user.get("role", "analyst"),
                    "email": user.get("email", ""),
                    "tabs": 1,
                    "ips": [ip],
                    "connected_at": connected_at,
                }
            else:
                grouped[username]["tabs"] = int(grouped[username]["tabs"]) + 1  # type: ignore[arg-type]
                ips_list: List[str] = grouped[username]["ips"]  # type: ignore[assignment]
                if ip not in ips_list:
                    ips_list.append(ip)
                if connected_at and (
                    not grouped[username]["connected_at"]
                    or connected_at < str(grouped[username]["connected_at"])
                ):
                    grouped[username]["connected_at"] = connected_at
        return sorted(grouped.values(), key=lambda x: str(x["username"]).lower())

    async def get_active_users(self) -> List[Dict[str, object]]:
        async with self._lock:
            return self.get_active_users_sync()

    async def broadcast_presence(self):
        active_users = await self.get_active_users()
        await self.broadcast(
            {
                "event_type": "ACTIVE_USERS",
                "data": {
                    "users": active_users,
                    "count": len(active_users),
                },
            }
        )

    async def broadcast(self, message: dict, admin_only: bool = False):
        async with self._lock:
            snapshot = list(self.active_connections)

        stale: List[WebSocket] = []
        for entry in snapshot:
            ws: WebSocket = entry["ws"]  # type: ignore[assignment]
            user = entry.get("user")
            if admin_only and (not isinstance(user, dict) or user.get("role") != "admin"):
                continue
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)

        for ws in stale:
            await self.disconnect(ws)


manager = ConnectionManager()


@router.websocket("/ws/events")
async def websocket_endpoint(websocket: WebSocket):
    token = websocket.query_params.get("token")
    if not token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    user = await get_user_from_token(token)
    if user is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await manager.connect(websocket, user=user)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        pass
    finally:
        await manager.disconnect(websocket)