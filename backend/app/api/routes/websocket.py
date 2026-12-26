import asyncio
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
        async with self._lock:
            self.active_connections.append({"ws": websocket, "user": user})

    async def disconnect(self, websocket: WebSocket):
        async with self._lock:
            self.active_connections = [
                entry for entry in self.active_connections if entry["ws"] is not websocket
            ]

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