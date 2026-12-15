from typing import Any

from fastapi import WebSocket


class AgentConnectionManager:
    """Tracks live WebSocket connections for enrolled Windows Agents."""

    def __init__(self) -> None:
        self._by_device: dict[str, WebSocket] = {}
        self._device_child: dict[str, str] = {}

    async def connect(self, device_id: str, child_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        old = self._by_device.get(device_id)
        if old is not None:
            try:
                await old.close(code=1000)
            except Exception:
                pass
        self._by_device[device_id] = websocket
        self._device_child[device_id] = child_id

    def disconnect(self, device_id: str, websocket: WebSocket | None = None) -> None:
        current = self._by_device.get(device_id)
        if current is not None and (websocket is None or current is websocket):
            self._by_device.pop(device_id, None)
            self._device_child.pop(device_id, None)

    def is_connected(self, device_id: str) -> bool:
        return device_id in self._by_device

    async def send_to_device(self, device_id: str, payload: dict[str, Any]) -> bool:
        ws = self._by_device.get(device_id)
        if ws is None:
            return False
        try:
            await ws.send_json(payload)
            return True
        except Exception:
            self.disconnect(device_id, ws)
            return False

    async def broadcast_to_child(self, child_id: str, payload: dict[str, Any]) -> int:
        sent = 0
        targets = [dev_id for dev_id, cid in list(self._device_child.items()) if cid == child_id]
        for dev_id in targets:
            if await self.send_to_device(dev_id, payload):
                sent += 1
        return sent

    async def disconnect_device(self, device_id: str, code: int = 4401, reason: str = "device_revoked") -> None:
        ws = self._by_device.pop(device_id, None)
        self._device_child.pop(device_id, None)
        if ws is not None:
            try:
                await ws.close(code=code, reason=reason)
            except Exception:
                pass


ws_manager = AgentConnectionManager()
