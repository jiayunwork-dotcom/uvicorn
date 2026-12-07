"""Tests for cancelling the task running ``Server.serve()``.

When a host runs Uvicorn inside its own event loop and cancels the task
returned by ``asyncio.create_task(server.serve(...))``, the cancellation must
not skip the server cleanup. By the time the awaiter observes
``asyncio.CancelledError``:

* every listener created by the server and every socket handed to ``serve()``
  are closed and no longer accepting;
* the lifespan call has exited;
* ``lifespan.shutdown`` is sent at most once, and only when
  ``lifespan.startup.complete`` was sent;
* in-flight HTTP requests get the existing ``timeout_graceful_shutdown``
  grace, and timed-out request tasks are fully cleaned up before the
  lifespan shutdown event;
* a cancellation arriving while a normal shutdown is already running completes
  that same shutdown, even if cancellation is requested again.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from uvicorn.config import Config
from uvicorn.server import Server

pytestmark = pytest.mark.anyio


def unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_listening_socket() -> tuple[socket.socket, int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    return sock, sock.getsockname()[1]


def assert_not_accepting(port: int) -> None:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(2)
    try:
        with pytest.raises(OSError):
            probe.connect(("127.0.0.1", port))
    finally:
        probe.close()


async def cancel_serve_and_expect_cancelled(task: asyncio.Task[None], *, timeout: float = 15.0) -> None:
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=timeout)
    assert task.cancelled()


class LifespanRecorder:
    """Lifespan + HTTP app that records the lifespan message sequence."""

    def __init__(self, *, hold_startup: bool = False, shutdown_gate: asyncio.Event | None = None) -> None:
        self.events: list[str] = []
        self.startup_received = asyncio.Event()
        self.startup_complete_sent = asyncio.Event()
        self.shutdown_received = asyncio.Event()
        self.shutdown_complete_sent = asyncio.Event()
        self.startup_cancelled = asyncio.Event()
        self._hold_startup = hold_startup
        self._startup_gate = asyncio.Event()
        self._shutdown_gate = shutdown_gate

    async def __call__(self, scope: Any, receive: Callable[[], Any], send: Callable[[dict[str, Any]], Any]) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                kind = message["type"]
                self.events.append(kind)
                if kind == "lifespan.startup":
                    self.startup_received.set()
                    if self._hold_startup:
                        try:
                            await self._startup_gate.wait()
                        except asyncio.CancelledError:
                            self.events.append("lifespan.startup.cancelled")
                            self.startup_cancelled.set()
                            raise
                    else:
                        await send({"type": "lifespan.startup.complete"})
                        self.startup_complete_sent.set()
                elif kind == "lifespan.shutdown":
                    self.shutdown_received.set()
                    if self._shutdown_gate is not None:
                        await self._shutdown_gate.wait()
                    await asyncio.sleep(0.02)
                    await send({"type": "lifespan.shutdown.complete"})
                    self.shutdown_complete_sent.set()
                    return
            return

        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})


def make_server(app: Any, port: int, **config_kwargs: Any) -> Server:
    config = Config(app=app, lifespan="on", host="127.0.0.1", port=port, **config_kwargs)
    return Server(config)


async def wait_until(predicate: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition was not reached before timeout")
        await asyncio.sleep(0.01)


@pytest.mark.parametrize("pass_socket", [True, False], ids=["passed-socket", "self-bound"])
async def test_cancel_after_startup_completed_runs_full_shutdown(pass_socket: bool) -> None:
    app = LifespanRecorder()
    host_sock: socket.socket | None = None
    if pass_socket:
        host_sock, port = make_listening_socket()
        sockets = [host_sock]
    else:
        port = unused_port()
        sockets = None

    server = make_server(app, port, timeout_graceful_shutdown=5)
    task = asyncio.create_task(server.serve(sockets=sockets))

    try:
        await asyncio.wait_for(app.startup_complete_sent.wait(), timeout=5)
        await wait_until(lambda: server.started)
        listen_port = port if pass_socket else server.servers[0].sockets[0].getsockname()[1]

        await cancel_serve_and_expect_cancelled(task)

        # Exactly one shutdown message, and the app completed it.
        assert app.events.count("lifespan.startup") == 1
        assert app.events.count("lifespan.shutdown") == 1
        await asyncio.wait_for(app.shutdown_complete_sent.wait(), timeout=5)
        assert server.lifespan.main_task is not None
        assert server.lifespan.main_task.done()

        # The host socket and every server listener are closed and reject new
        # connections.
        if host_sock is not None:
            assert host_sock.fileno() == -1
        assert_not_accepting(listen_port)
        for listener in server.servers:
            assert not listener.is_serving()

        # No lifespan/serve tasks left in the loop.
        assert server.lifespan.main_task.done()
    finally:
        if host_sock is not None and host_sock.fileno() != -1:
            host_sock.close()
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)


async def test_cancel_before_startup_complete_waits_lifespan_exit_without_shutdown() -> None:
    app = LifespanRecorder(hold_startup=True)
    host_sock, port = make_listening_socket()
    server = make_server(app, port)
    task = asyncio.create_task(server.serve(sockets=[host_sock]))

    try:
        await asyncio.wait_for(app.startup_received.wait(), timeout=5)
        # The app has received startup but has not sent startup.complete.
        assert not app.startup_complete_sent.is_set()

        await cancel_serve_and_expect_cancelled(task)

        # The lifespan call was cancelled and ran its cancellation cleanup.
        await asyncio.wait_for(app.startup_cancelled.wait(), timeout=5)
        assert app.events == ["lifespan.startup", "lifespan.startup.cancelled"]
        assert server.lifespan.main_task is not None
        assert server.lifespan.main_task.done()

        # No shutdown event was ever sent, and the handed socket is closed.
        assert app.shutdown_received.is_set() is False
        assert host_sock.fileno() == -1
        assert_not_accepting(port)
    finally:
        if host_sock.fileno() != -1:
            host_sock.close()
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)


async def test_cancel_after_startup_complete_but_before_listening_sends_shutdown_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = LifespanRecorder()
    host_sock, port = make_listening_socket()
    server = make_server(app, port)

    create_entered = asyncio.Event()
    release_create = asyncio.Event()
    original_create_server = server._create_server

    async def slow_create_server(server_coro: Any) -> Any:
        create_entered.set()
        try:
            await release_create.wait()
        except asyncio.CancelledError:
            # The serve task is cancelled before the real helper consumed the
            # `create_server` coroutine; close it so it is not left un-awaited.
            server_coro.close()
            raise
        return await original_create_server(server_coro)

    monkeypatch.setattr(server, "_create_server", slow_create_server)

    task = asyncio.create_task(server.serve(sockets=[host_sock]))
    try:
        await asyncio.wait_for(app.startup_complete_sent.wait(), timeout=5)
        await asyncio.wait_for(create_entered.wait(), timeout=5)
        # Cancellation lands while listener creation is still pending, i.e.
        # after the startup receipt but before `server.started`/listening.
        assert not server.started

        await cancel_serve_and_expect_cancelled(task)

        assert app.events.count("lifespan.shutdown") == 1
        await asyncio.wait_for(app.shutdown_complete_sent.wait(), timeout=5)
        assert host_sock.fileno() == -1
    finally:
        release_create.set()
        if host_sock.fileno() != -1:
            host_sock.close()
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)


async def test_close_listeners_awaits_orphaned_creation_task(unused_tcp_port: int) -> None:
    # Simulate a `create_server` task that produced a Server but was never
    # recorded in `server.servers` because cancellation interrupted the await.
    config = Config(app=LifespanRecorder(), lifespan="on", port=unused_tcp_port)
    server = Server(config)
    loop = asyncio.get_running_loop()
    creation = asyncio.create_task(
        loop.create_server(lambda: asyncio.Protocol(), host="127.0.0.1", port=unused_tcp_port)
    )
    server._server_creation_tasks.add(creation)

    await server._close_listeners(None)

    assert creation.done() and not creation.cancelled()
    orphan = creation.result()
    assert not orphan.is_serving()
    assert_not_accepting(unused_tcp_port)


async def test_cancel_within_grace_delivers_inflight_response_before_lifespan_shutdown(
    http_protocol_cls: type,
) -> None:
    order: list[str] = []
    request_started = asyncio.Event()
    release_request = asyncio.Event()

    async def app(scope: Any, receive: Callable[[], Any], send: Callable[[dict[str, Any]], Any]) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    order.append("lifespan.shutdown")
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return

        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"start-", "more_body": True})
        request_started.set()
        await release_request.wait()
        await send({"type": "http.response.body", "body": b"end", "more_body": False})
        order.append("request.response.complete")

    port = unused_port()
    server = make_server(app, port, timeout_graceful_shutdown=5, http=http_protocol_cls)
    task = asyncio.create_task(server.serve())
    try:
        await wait_until(lambda: server.started)
        async with httpx.AsyncClient() as client:
            request_task = asyncio.create_task(client.get(f"http://127.0.0.1:{port}/"))
            await asyncio.wait_for(request_started.wait(), timeout=5)

            task.cancel()
            # Let the in-flight request finish inside the grace period.
            release_request.set()

            response = await asyncio.wait_for(request_task, timeout=10)
            assert response.status_code == 200
            assert response.text == "start-end"

            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=15)
            assert task.cancelled()

        assert order == ["request.response.complete", "lifespan.shutdown"]
        assert server.lifespan.main_task is not None and server.lifespan.main_task.done()
        assert_not_accepting(port)
    finally:
        release_request.set()
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)


async def test_cancel_grace_timeout_cancels_requests_and_waits_cleanup_before_shutdown(
    caplog: pytest.LogCaptureFixture,
    http_protocol_cls: type,
) -> None:
    order: list[str] = []
    request_started = asyncio.Event()
    request_cleanup_done = asyncio.Event()
    never_release = asyncio.Event()

    async def app(scope: Any, receive: Callable[[], Any], send: Callable[[dict[str, Any]], Any]) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    order.append("lifespan.shutdown")
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return

        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"partial", "more_body": True})
        request_started.set()
        try:
            await never_release.wait()
        except asyncio.CancelledError:
            # The request task is cancelled after the grace period; run a
            # short exit cleanup before letting the cancellation propagate.
            order.append("request.cancellation-cleanup")
            await asyncio.sleep(0.05)
            request_cleanup_done.set()
            raise

    port = unused_port()
    server = make_server(app, port, timeout_graceful_shutdown=0.3, http=http_protocol_cls)
    task = asyncio.create_task(server.serve())
    try:
        await wait_until(lambda: server.started)
        async with httpx.AsyncClient() as client:
            request_task = asyncio.create_task(client.get(f"http://127.0.0.1:{port}/"))
            await asyncio.wait_for(request_started.wait(), timeout=5)

            task.cancel()

            with pytest.raises(httpx.HTTPError):
                await asyncio.wait_for(request_task, timeout=10)

            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=15)
            assert task.cancelled()

        await asyncio.wait_for(request_cleanup_done.wait(), timeout=5)
        # Request exit cleanup finished before the lifespan shutdown message.
        assert order == ["request.cancellation-cleanup", "lifespan.shutdown"]
        assert "Cancel 1 running task(s), timeout graceful shutdown exceeded" in caplog.text
        assert server.lifespan.main_task is not None and server.lifespan.main_task.done()
        assert_not_accepting(port)
    finally:
        never_release.set()
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)


async def test_cancel_during_normal_shutdown_completes_same_shutdown() -> None:
    shutdown_gate = asyncio.Event()
    app = LifespanRecorder(shutdown_gate=shutdown_gate)
    host_sock, port = make_listening_socket()
    server = make_server(app, port, timeout_graceful_shutdown=5)
    task = asyncio.create_task(server.serve(sockets=[host_sock]))

    try:
        await wait_until(lambda: server.started)

        # A normal shutdown has already started (as a signal-driven exit would
        # trigger it via `should_exit` -> `main_loop` -> `shutdown`).
        server.should_exit = True
        await asyncio.wait_for(app.shutdown_received.wait(), timeout=5)

        # Cancel the serve task while the lifespan shutdown is in flight, and
        # request cancellation once more while cleanup is still running.
        task.cancel()
        await asyncio.sleep(0.05)
        task.cancel()

        # The delivered shutdown is allowed to run to completion.
        shutdown_gate.set()

        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=15)
        assert task.cancelled()

        await asyncio.wait_for(app.shutdown_complete_sent.wait(), timeout=5)
        assert app.events.count("lifespan.shutdown") == 1
        assert server.lifespan.main_task is not None and server.lifespan.main_task.done()
        assert host_sock.fileno() == -1
        assert_not_accepting(port)
    finally:
        shutdown_gate.set()
        if host_sock.fileno() != -1:
            host_sock.close()
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)


async def test_normal_shutdown_without_cancellation_keeps_existing_behavior() -> None:
    app = LifespanRecorder()
    port = unused_port()
    server = make_server(app, port)
    task = asyncio.create_task(server.serve())

    try:
        await asyncio.wait_for(app.startup_complete_sent.wait(), timeout=5)
        await wait_until(lambda: server.started)

        # Trigger the regular exit path instead of cancelling the task.
        server.should_exit = True
        await asyncio.wait_for(task, timeout=10)
        assert task.result() is None

        assert app.events == ["lifespan.startup", "lifespan.shutdown"]
        await asyncio.wait_for(app.shutdown_complete_sent.wait(), timeout=5)
        assert_not_accepting(port)
    finally:
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)


async def test_await_cleanup_propagates_cancelled_cleanup_task() -> None:
    server = Server(Config(app=LifespanRecorder(), lifespan="on"))
    cleanup = asyncio.create_task(asyncio.sleep(3600))
    cleanup.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await cleanup

    with pytest.raises(asyncio.CancelledError):
        await server._await_cleanup_through_cancellation(cleanup)


async def test_cleanup_failure_is_propagated_when_serve_is_cancelled(
    monkeypatch: pytest.MonkeyPatch,
    unused_tcp_port: int,
) -> None:
    app = LifespanRecorder()
    server = make_server(app, unused_tcp_port)
    task = asyncio.create_task(server.serve())

    async def failing_shutdown(sockets: list[socket.socket] | None = None) -> None:
        raise RuntimeError("cleanup failed")

    try:
        await asyncio.wait_for(app.startup_complete_sent.wait(), timeout=5)
        await wait_until(lambda: server.started)
        monkeypatch.setattr(server, "shutdown", failing_shutdown)

        task.cancel()
        with pytest.raises(RuntimeError, match="cleanup failed"):
            await asyncio.wait_for(task, timeout=10)
    finally:
        # The patched shutdown never ran the real cleanup; release resources.
        await server._close_listeners(None)
        lifespan_task = server.lifespan.main_task
        if lifespan_task is not None and not lifespan_task.done():
            lifespan_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await lifespan_task
        if not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)
