from __future__ import annotations

import asyncio
import importlib.util
import logging
import socket
import sys
from pathlib import Path

import msgpack
import pytest

from aleph.vm.agent.run import build_asgi_scope, build_event_scope

RUNTIME_INIT = Path(__file__).resolve().parents[2] / "runtimes" / "aleph-debian-12-python" / "init1.py"


class _FakeVsockSocket:
    """The runtime module opens its vsock listeners at import time."""

    def bind(self, *_args) -> None:
        pass

    def listen(self, *_args) -> None:
        pass

    def connect(self, *_args) -> None:
        pass

    def sendall(self, *_args) -> None:
        pass

    def close(self) -> None:
        pass


@pytest.fixture()
def runtime(monkeypatch):
    original_socket = socket.socket
    socket.socket = lambda *_args, **_kwargs: _FakeVsockSocket()  # type: ignore[assignment,misc]
    try:
        spec = importlib.util.spec_from_file_location("aleph_runtime_init1", RUNTIME_INIT)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, spec.name, module)
        spec.loader.exec_module(module)
    finally:
        socket.socket = original_socket  # type: ignore[assignment,misc]
    return module


@pytest.mark.asyncio
async def test_http_response_to_lifespan_fails_fast_without_looping(runtime, caplog):
    """A raw ASGI app that answers every scope as HTTP must be rejected once,
    not invoked in a warning/subprocess loop for 30 seconds."""
    calls = 0

    async def app(scope, receive, send):
        nonlocal calls
        calls += 1
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    manager = runtime.LifespanManager(app)
    with caplog.at_level(logging.WARNING):
        with pytest.raises(runtime.LifespanError, match="Unexpected response to lifespan"):
            await asyncio.wait_for(manager.startup(timeout=1), timeout=1)

    assert calls == 1
    assert caplog.text.count("Unexpected response to lifespan") == 1


@pytest.mark.asyncio
async def test_application_returning_without_lifespan_message_fails_fast(runtime):
    calls = 0

    async def app(scope, receive, send):
        nonlocal calls
        calls += 1

    manager = runtime.LifespanManager(app)
    with pytest.raises(runtime.LifespanError, match="returned without sending lifespan.startup.complete"):
        await asyncio.wait_for(manager.startup(timeout=1), timeout=1)

    assert calls == 1


@pytest.mark.asyncio
async def test_lifespan_startup_failed_is_reported(runtime):
    async def app(scope, receive, send):
        await receive()
        await send({"type": "lifespan.startup.failed", "message": "database unavailable"})

    manager = runtime.LifespanManager(app)
    with pytest.raises(runtime.LifespanError, match="database unavailable"):
        await manager.startup(timeout=1)


@pytest.mark.asyncio
async def test_lifespan_keeps_app_alive_until_shutdown(runtime):
    events: list[str] = []

    async def app(scope, receive, send):
        message = await receive()
        assert message["type"] == "lifespan.startup"
        events.append("startup")
        await send({"type": "lifespan.startup.complete"})
        message = await receive()
        assert message["type"] == "lifespan.shutdown"
        events.append("shutdown")
        await send({"type": "lifespan.shutdown.complete"})

    manager = runtime.LifespanManager(app)
    await manager.startup(timeout=1)

    assert events == ["startup"]
    assert not manager._shutdown_done.is_set()

    await manager.shutdown(timeout=1)

    assert events == ["startup", "shutdown"]


@pytest.mark.asyncio
async def test_lifespan_manager_drives_a_fastapi_lifespan_once(runtime):
    from contextlib import asynccontextmanager

    from fastapi import FastAPI

    events: list[str] = []

    @asynccontextmanager
    async def lifespan(_app):
        events.append("startup")
        yield
        events.append("shutdown")

    manager = runtime.LifespanManager(FastAPI(lifespan=lifespan))
    await manager.startup(timeout=2)

    assert events == ["startup"]

    await manager.shutdown(timeout=2)

    assert events == ["startup", "shutdown"]


@pytest.mark.asyncio
async def test_asgi_http_response_streams_are_assembled(runtime):
    async def app(scope, receive, send):
        assert scope["type"] == "http"
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [[b"content-type", b"text/plain"]],
            }
        )
        await send({"type": "http.response.body", "body": b"hello ", "more_body": True})
        await send({"type": "http.response.body", "body": b"world", "more_body": False})

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "headers": [],
        "body": b"",
    }
    headers, body, _output, _output_data = await runtime.run_python_code_http(app, scope)

    assert headers["status"] == 200
    assert body == {"type": "http.response.body", "body": b"hello world"}


@pytest.mark.asyncio
async def test_asgi_app_returning_without_response_fails_fast(runtime):
    async def app(scope, receive, send):
        return

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "headers": [],
        "body": b"",
    }
    with pytest.raises(runtime.ASGIProtocolError, match="returned without sending http.response.start"):
        await asyncio.wait_for(runtime.run_python_code_http(app, scope), timeout=1)


@pytest.mark.asyncio
async def test_asgi_app_catching_send_errors_cannot_loop_forever(runtime):
    async def app(scope, receive, send):
        while True:
            try:
                await send({"type": "http.response.start", "status": 200, "headers": []})
            except Exception:
                pass

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "headers": [],
        "body": b"",
    }
    with pytest.raises(runtime.ASGIProtocolError, match="sent http.response.start twice"):
        await asyncio.wait_for(runtime.run_python_code_http(app, scope), timeout=2)


@pytest.mark.asyncio
async def test_asgi_app_that_keeps_running_after_response_is_cancelled(runtime, monkeypatch):
    cancelled = asyncio.Event()

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "headers": [],
        "body": b"",
    }
    headers, body, _output, _output_data = await asyncio.wait_for(runtime.run_python_code_http(app, scope), timeout=3)

    assert headers["status"] == 200
    assert body["body"] == b"ok"
    assert cancelled.is_set()


@pytest.mark.asyncio
async def test_process_instruction_cleans_up_a_hung_app_after_request_timeout(runtime, monkeypatch):
    cancelled = asyncio.Event()

    async def app(scope, receive, send):
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    monkeypatch.setattr(runtime, "REQUEST_TIMEOUT_GRACE_SECONDS", 0.05)
    instruction = msgpack.dumps(
        {
            "scope": {
                "type": "http",
                "method": "GET",
                "path": "/",
                "query_string": b"",
                "headers": [],
                "body": b"",
                "aleph.timeout": 0.05,
            }
        }
    )

    results = [
        chunk
        async for chunk in runtime.process_instruction(
            instruction=instruction,
            interface=runtime.Interface.asgi,
            application=app,
        )
    ]
    result = msgpack.loads(results[0], raw=False)

    assert "error" in result
    assert cancelled.is_set()


@pytest.mark.asyncio
async def test_agent_scopes_carry_the_request_timeout(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    request = MagicMock()
    request.raw_headers = [(b"host", b"example.com")]
    request.method = "GET"
    request.query_string = b""
    request.read = AsyncMock(return_value=b"body")

    scope = await build_asgi_scope("/path", request, timeout=60)
    assert scope["aleph.timeout"] == 60
    assert scope["body"] == b"body"

    event_scope = await build_event_scope({"event": "data"}, timeout=30)
    assert event_scope["aleph.timeout"] == 30
    assert event_scope["body"] == {"event": "data"}
