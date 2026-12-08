# SPDX-License-Identifier: AGPL-3.0-or-later
"""A minimal synchronous ASGI client for the HTTP tests (P1 E9), no extra dependency.

Runs the application on a private event loop in a background thread (so the worker threads of
the runtime work exactly as under uvicorn), drives the lifespan, and sends raw requests: exact
headers (duplicates included), the body in chosen chunks, the scheme the server would report,
and an optional client disconnect.
"""

import asyncio
import json
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from starlette.types import ASGIApp, Message


@dataclass
class Response:
    status_code: int
    raw_headers: list[tuple[str, str]]
    content: bytes

    @property
    def headers(self) -> dict[str, str]:
        return dict(self.raw_headers)

    def header_values(self, name: str) -> list[str]:
        return [v for k, v in self.raw_headers if k == name.lower()]

    def json(self) -> Any:
        return json.loads(self.content)

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", "replace")


@dataclass
class AsgiClient:
    app: ASGIApp
    loop: asyncio.AbstractEventLoop = field(default_factory=asyncio.new_event_loop)
    _thread: threading.Thread | None = None
    _lifespan: Any = None
    _to_app: "asyncio.Queue[Message] | None" = None
    _from_app: "asyncio.Queue[Message] | None" = None

    def _run(self, coro: Any, timeout: float = 120) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def start(self) -> None:
        self._thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._thread.start()

        async def startup() -> Message:
            self._to_app, self._from_app = asyncio.Queue(), asyncio.Queue()
            scope = {"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}
            self._lifespan = asyncio.ensure_future(self.app(scope, self._to_app.get, self._from_app.put))
            await self._to_app.put({"type": "lifespan.startup"})
            return await self._from_app.get()

        message = self._run(startup())
        if message["type"] != "lifespan.startup.complete":
            self.stop()
            raise RuntimeError(f"startup failed: {message.get('message', '')}")

    def stop(self) -> None:
        async def shutdown() -> None:
            lifespan, to_app, from_app = self._lifespan, self._to_app, self._from_app
            if lifespan is not None and to_app is not None and from_app is not None and not lifespan.done():
                await to_app.put({"type": "lifespan.shutdown"})
                await asyncio.wait_for(from_app.get(), 30)

        try:
            self._run(shutdown())
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            if self._thread is not None:
                self._thread.join(10)
            if not self.loop.is_running():
                self.loop.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Sequence[tuple[str, str]] = (),
        body: bytes | Sequence[bytes] = b"",
        scheme: str = "http",
        client: tuple[str, int] = ("10.0.0.2", 50000),
        disconnect_after_body: bool = False,
        incomplete_body: bool = False,
    ) -> Response:
        chunks = [body] if isinstance(body, bytes) else list(body)
        path_part, _, query = path.partition("?")
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": scheme,
            "path": path_part,
            "raw_path": path_part.encode(),
            "query_string": query.encode(),
            "root_path": "",
            "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers],
            "client": client,
            "server": ("engine.test", 443 if scheme == "https" else 80),
            "state": {},
        }

        async def call() -> Response:
            incoming: asyncio.Queue[Message] = asyncio.Queue()
            for i, chunk in enumerate(chunks):
                await incoming.put(
                    {
                        "type": "http.request",
                        "body": chunk,
                        "more_body": incomplete_body or i < len(chunks) - 1,
                    }
                )
            if not chunks:
                await incoming.put({"type": "http.request", "body": b"", "more_body": False})
            sent_body = False

            async def receive() -> Message:
                nonlocal sent_body
                if not incoming.empty():
                    message = incoming.get_nowait()
                    sent_body = not message.get("more_body", False)
                    return message
                if disconnect_after_body or sent_body:
                    if disconnect_after_body:
                        return {"type": "http.disconnect"}
                    await asyncio.sleep(3600)  # the app must not read past the end
                return {"type": "http.disconnect"}

            status = 0
            raw: list[tuple[str, str]] = []
            out = bytearray()

            async def send(message: Message) -> None:
                nonlocal status, raw
                if message["type"] == "http.response.start":
                    if status:
                        raise RuntimeError("two responses for one request")
                    status = message["status"]
                    raw = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in message["headers"]]
                elif message["type"] == "http.response.body":
                    out.extend(message.get("body", b""))

            await self.app(scope, receive, send)
            return Response(status, raw, bytes(out))

        return self._run(call())
