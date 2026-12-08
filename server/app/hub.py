import asyncio

from fastapi import WebSocket

class Hub:
    def __init__(self) -> None:
        self.conns: dict[str, WebSocket] = {}      # device_id -> kết nối đang mở

    async def register(self, device_id: str, ws: WebSocket) -> None:
        old = self.conns.get(device_id)
        self.conns[device_id] = ws
        if old is not None:                         # mỗi máy chỉ một kết nối
            try:
                await old.close(code=4000)
            except Exception:
                pass

    def drop(self, device_id: str, ws: WebSocket) -> None:
        if self.conns.get(device_id) is ws:         # chỉ xóa nếu đúng kết nối đó
            del self.conns[device_id]

    async def push(self, device_id: str, msg: dict) -> bool:
        ws = self.conns.get(device_id)
        if ws is None:
            return False
        try:
            await asyncio.wait_for(ws.send_json(msg), timeout=2)
            return True
        except Exception:
            self.drop(device_id, ws)
            return False

    async def kick(self, device_id: str, code: int = 4403) -> None:
        ws = self.conns.pop(device_id, None)
        if ws is not None:
            try:
                await ws.close(code=code)
            except Exception:
                pass

hub = Hub()