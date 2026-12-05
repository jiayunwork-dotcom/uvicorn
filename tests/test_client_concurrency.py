from __future__ import annotations

import asyncio
import ipaddress
from typing import TYPE_CHECKING, Any

import httpx
import pytest
import websockets
import websockets.client

from tests.protocols.test_http import MockLoop, MockTransport
from tests.response import Response
from tests.utils import run_server
from uvicorn._types import ASGIReceiveCallable, ASGISendCallable, Scope
from uvicorn.client_concurrency import (
    ClientConcurrencyLimiter,
    get_client_concurrency_limiter,
    normalize_client_ip,
    resolve_client_key,
)
from uvicorn.config import Config
from uvicorn.lifespan.off import LifespanOff
from uvicorn.middleware.proxy_headers import _TrustedHosts
from uvicorn.server import ServerState

if TYPE_CHECKING:
    import sys

    from uvicorn.protocols.http.h11_impl import H11Protocol
    from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol
    from uvicorn.protocols.websockets.websockets_impl import WebSocketProtocol
    from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol
    from uvicorn.protocols.websockets.wsproto_impl import WSProtocol as _WSProtocol

    if sys.version_info >= (3, 10):  # pragma: no cover
        from typing import TypeAlias
    else:  # pragma: no cover
        from typing_extensions import TypeAlias

    HTTPProtocol: TypeAlias = "type[H11Protocol | HttpToolsProtocol]"
    WSProtocol: TypeAlias = "type[WebSocketProtocol | WebSocketsSansIOProtocol | _WSProtocol]"

pytestmark = pytest.mark.anyio

SIMPLE_GET_REQUEST = b"\r\n".join([b"GET / HTTP/1.1", b"Host: example.org", b"", b""])

EXPECTED_429_RESPONSE = b"\r\n".join(
    [
        b"HTTP/1.1 429 Too Many Requests",
        b"content-type: text/plain; charset=utf-8",
        b"content-length: 17",
        b"connection: close",
        b"",
        b"Too Many Requests",
    ]
)


def get_request_with_xff(xff: str) -> bytes:
    return b"\r\n".join([b"GET / HTTP/1.1", b"Host: example.org", b"X-Forwarded-For: " + xff.encode(), b"", b""])


def get_connected_protocol(
    app: Any,
    http_protocol_cls: HTTPProtocol,
    server_state: ServerState | None = None,
    peername: tuple[str, int] | None = None,
    **kwargs: Any,
):
    loop = MockLoop()
    transport = MockTransport(peername=peername) if peername is not None else MockTransport()
    config = Config(app=app, **kwargs)
    lifespan = LifespanOff(config)
    server_state = server_state or ServerState()
    protocol = http_protocol_cls(
        config=config,
        server_state=server_state,
        app_state=lifespan.state,
        _loop=loop,  # type: ignore
    )
    protocol.connection_made(transport)  # type: ignore
    return protocol


class GatedApp:
    """ASGI app that holds every call open until the gate is released."""

    def __init__(self) -> None:
        self.calls = 0
        self.gate = asyncio.Event()

    async def __call__(self, scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        self.calls += 1
        await self.gate.wait()
        response = Response("Hello, world", media_type="text/plain")
        await response(scope, receive, send)


class FirstCallGatedApp:
    """ASGI app that only holds the first call open until the gate is released."""

    def __init__(self) -> None:
        self.calls = 0
        self.gate = asyncio.Event()

    async def __call__(self, scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        self.calls += 1
        if self.calls == 1:
            await self.gate.wait()
        response = Response("Hello, world", media_type="text/plain")
        await response(scope, receive, send)


# Config validation


@pytest.mark.parametrize("value", [0, -1, True, False, 1.5, "10"])
def test_limit_client_concurrency_invalid(value: Any) -> None:
    with pytest.raises(ValueError, match="'limit_client_concurrency' must be a positive integer"):
        Config(app=Response("Hello, world"), limit_client_concurrency=value)


@pytest.mark.parametrize("value", [None, 1, 10])
def test_limit_client_concurrency_valid(value: int | None) -> None:
    config = Config(app=Response("Hello, world"), limit_client_concurrency=value)
    assert config.limit_client_concurrency == value


@pytest.mark.parametrize("forwarded_allow_ips", ["*", ["*"]])
def test_limit_client_concurrency_rejects_trust_all_proxy_headers(forwarded_allow_ips: Any) -> None:
    with pytest.raises(ValueError, match="cannot be combined with 'proxy_headers'"):
        Config(
            app=Response("Hello, world"),
            limit_client_concurrency=1,
            proxy_headers=True,
            forwarded_allow_ips=forwarded_allow_ips,
        )


def test_limit_client_concurrency_allows_trust_all_when_proxy_headers_disabled() -> None:
    config = Config(
        app=Response("Hello, world"),
        limit_client_concurrency=1,
        proxy_headers=False,
        forwarded_allow_ips="*",
    )
    assert config.limit_client_concurrency == 1


def test_limit_client_concurrency_allows_specific_trusted_hosts() -> None:
    config = Config(
        app=Response("Hello, world"),
        limit_client_concurrency=1,
        forwarded_allow_ips="10.0.0.1, 10.0.0.2",
    )
    assert config.limit_client_concurrency == 1


# Client key normalization


@pytest.mark.parametrize(
    "host,expected",
    [
        ("1.2.3.4", ipaddress.IPv4Address("1.2.3.4")),
        ("::1", ipaddress.IPv6Address("::1")),
        ("0:0:0:0:0:0:0:1", ipaddress.IPv6Address("::1")),
        ("2001:0DB8::1", ipaddress.IPv6Address("2001:db8::1")),
        # IPv4-mapped IPv6 addresses count as the IPv4 address.
        ("::ffff:1.2.3.4", ipaddress.IPv4Address("1.2.3.4")),
        ("::ffff:102:304", ipaddress.IPv4Address("1.2.3.4")),
        # Scoped literals, non-IP hosts and missing values are not usable.
        ("fe80::1%eth0", None),
        ("not-an-ip", None),
        ("", None),
        (None, None),
    ],
)
def test_normalize_client_ip(host: str | None, expected: Any) -> None:
    assert normalize_client_ip(host) == expected


def test_resolve_client_key_uses_forwarded_host_for_trusted_proxy() -> None:
    trusted_hosts = _TrustedHosts("127.0.0.1")
    headers = [(b"x-forwarded-for", b"9.9.9.9")]
    key = resolve_client_key(("127.0.0.1", 1234), headers, trusted_hosts)
    assert key == ipaddress.IPv4Address("9.9.9.9")


def test_resolve_client_key_ignores_forwarded_host_for_untrusted_proxy() -> None:
    trusted_hosts = _TrustedHosts("10.0.0.1")
    headers = [(b"x-forwarded-for", b"9.9.9.9")]
    key = resolve_client_key(("127.0.0.1", 1234), headers, trusted_hosts)
    assert key == ipaddress.IPv4Address("127.0.0.1")


def test_resolve_client_key_falls_back_to_peer_on_invalid_forwarded_host() -> None:
    trusted_hosts = _TrustedHosts("127.0.0.1")
    headers = [(b"x-forwarded-for", b"unknown")]
    key = resolve_client_key(("127.0.0.1", 1234), headers, trusted_hosts)
    assert key == ipaddress.IPv4Address("127.0.0.1")


def test_resolve_client_key_without_trusted_hosts_uses_peer() -> None:
    headers = [(b"x-forwarded-for", b"9.9.9.9")]
    key = resolve_client_key(("127.0.0.1", 1234), headers, None)
    assert key == ipaddress.IPv4Address("127.0.0.1")


def test_resolve_client_key_shared_bucket_without_usable_ip() -> None:
    assert resolve_client_key(None, [], None) is None
    assert resolve_client_key(("not-an-ip", 0), [], None) is None


# Limiter and permit semantics


def test_limiter_counts_per_client() -> None:
    limiter = ClientConcurrencyLimiter(2)
    key_a = ipaddress.IPv4Address("1.2.3.4")
    key_b = ipaddress.IPv4Address("5.6.7.8")
    permit_a1 = limiter.acquire(key_a)
    permit_a2 = limiter.acquire(key_a)
    assert permit_a1 is not None and permit_a2 is not None
    assert limiter.acquire(key_a) is None
    # Other clients have their own allowance.
    assert limiter.acquire(key_b) is not None

    # Releasing one slot decrements the usage without emptying the bucket.
    permit_a1.app_exited()
    permit_a1.exchange_finished()
    assert limiter.usage(key_a) == 1
    permit_a2.app_exited()
    permit_a2.exchange_finished()
    assert limiter.usage(key_a) == 0


def test_permit_released_only_after_app_exit_and_exchange_end() -> None:
    limiter = ClientConcurrencyLimiter(1)
    key = ipaddress.IPv4Address("1.2.3.4")
    permit = limiter.acquire(key)
    assert permit is not None

    permit.app_exited()
    assert limiter.usage(key) == 1
    assert limiter.acquire(key) is None

    permit.exchange_finished()
    assert limiter.usage(key) == 0
    assert limiter.acquire(key) is not None


def test_permit_released_in_reverse_order_and_idempotent() -> None:
    limiter = ClientConcurrencyLimiter(1)
    key = ipaddress.IPv4Address("1.2.3.4")
    permit = limiter.acquire(key)
    assert permit is not None

    permit.exchange_finished()
    assert limiter.usage(key) == 1
    permit.app_exited()
    assert limiter.usage(key) == 0

    # Repeated notifications are harmless.
    permit.app_exited()
    permit.exchange_finished()
    assert limiter.usage(key) == 0


def test_limiter_is_created_lazily_per_server_state() -> None:
    config = Config(app=Response("Hello, world"), limit_client_concurrency=1)
    state_one, state_two = ServerState(), ServerState()

    limiter_one = get_client_concurrency_limiter(state_one, config)
    assert limiter_one is get_client_concurrency_limiter(state_one, config)
    assert limiter_one is not get_client_concurrency_limiter(state_two, config)

    config_without_limit = Config(app=Response("Hello, world"))
    assert get_client_concurrency_limiter(ServerState(), config_without_limit) is None


# HTTP protocol behavior


async def test_http_429_when_client_limit_exceeded(http_protocol_cls: HTTPProtocol):
    app = GatedApp()
    server_state = ServerState()

    protocol_one = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 1234), limit_client_concurrency=1
    )
    protocol_one.data_received(SIMPLE_GET_REQUEST)
    task = asyncio.ensure_future(protocol_one.loop.run_one())
    await asyncio.sleep(0.05)
    assert app.calls == 1

    # A second connection from the same client IP is rejected with 429,
    # without calling the application.
    protocol_two = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 5678), limit_client_concurrency=1
    )
    protocol_two.data_received(SIMPLE_GET_REQUEST)
    await protocol_two.loop.run_one()
    assert protocol_two.transport.buffer == EXPECTED_429_RESPONSE
    assert app.calls == 1

    # Once the first request finishes, the slot is released.
    app.gate.set()
    await task
    assert b"HTTP/1.1 200 OK" in protocol_one.transport.buffer

    protocol_three = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 9999), limit_client_concurrency=1
    )
    protocol_three.data_received(SIMPLE_GET_REQUEST)
    await protocol_three.loop.run_one()
    assert b"HTTP/1.1 200 OK" in protocol_three.transport.buffer


async def test_http_client_limits_are_independent(http_protocol_cls: HTTPProtocol):
    app = GatedApp()
    server_state = ServerState()

    protocol_one = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 1234), limit_client_concurrency=1
    )
    protocol_one.data_received(SIMPLE_GET_REQUEST)
    task = asyncio.ensure_future(protocol_one.loop.run_one())
    await asyncio.sleep(0.05)
    assert app.calls == 1

    # A different client IP has its own allowance.
    protocol_two = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.2", 1234), limit_client_concurrency=1
    )
    protocol_two.data_received(SIMPLE_GET_REQUEST)
    task_two = asyncio.ensure_future(protocol_two.loop.run_one())
    await asyncio.sleep(0.05)
    assert app.calls == 2

    app.gate.set()
    await task
    await task_two
    assert b"HTTP/1.1 200 OK" in protocol_one.transport.buffer
    assert b"HTTP/1.1 200 OK" in protocol_two.transport.buffer


async def test_http_slot_released_for_keep_alive_connection(http_protocol_cls: HTTPProtocol):
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app, http_protocol_cls, limit_client_concurrency=1)

    # Sequential requests on the same keep-alive connection each acquire and
    # release a slot: an idle keep-alive connection holds no slot.
    for _ in range(3):
        protocol.data_received(SIMPLE_GET_REQUEST)
        await protocol.loop.run_one()
        assert b"HTTP/1.1 200 OK" in protocol.transport.buffer
        protocol.transport.clear_buffer()


async def test_http_slot_held_while_app_runs_after_response(http_protocol_cls: HTTPProtocol):
    gate = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        response = Response("Hello, world", media_type="text/plain")
        await response(scope, receive, send)
        await gate.wait()

    server_state = ServerState()
    protocol_one = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 1234), limit_client_concurrency=1
    )
    protocol_one.data_received(SIMPLE_GET_REQUEST)
    task = asyncio.ensure_future(protocol_one.loop.run_one())
    await asyncio.sleep(0.05)
    # The response was sent, but the app is still running: the slot is held.
    assert b"HTTP/1.1 200 OK" in protocol_one.transport.buffer

    protocol_two = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 5678), limit_client_concurrency=1
    )
    protocol_two.data_received(SIMPLE_GET_REQUEST)
    await protocol_two.loop.run_one()
    assert protocol_two.transport.buffer == EXPECTED_429_RESPONSE

    gate.set()
    await task


async def test_http_slot_held_until_app_exits_after_disconnect(http_protocol_cls: HTTPProtocol):
    gate = asyncio.Event()
    calls = 0
    cleanup_done = False

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        nonlocal calls, cleanup_done
        calls += 1
        if calls > 1:
            response = Response("Hello, world", media_type="text/plain")
            await response(scope, receive, send)
            return
        # First call: wait for the disconnect, then clean up slowly.
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                break
        await gate.wait()
        cleanup_done = True

    server_state = ServerState()
    protocol_one = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 1234), limit_client_concurrency=1
    )
    protocol_one.data_received(SIMPLE_GET_REQUEST)
    task = asyncio.ensure_future(protocol_one.loop.run_one())
    await asyncio.sleep(0.05)

    # The connection drops: the exchange is over, but the app is still
    # cleaning up, so the slot remains held.
    protocol_one.connection_lost(None)
    await asyncio.sleep(0.05)

    protocol_two = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 5678), limit_client_concurrency=1
    )
    protocol_two.data_received(SIMPLE_GET_REQUEST)
    await protocol_two.loop.run_one()
    assert protocol_two.transport.buffer == EXPECTED_429_RESPONSE

    gate.set()
    await task
    assert cleanup_done

    protocol_three = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 9999), limit_client_concurrency=1
    )
    protocol_three.data_received(SIMPLE_GET_REQUEST)
    await protocol_three.loop.run_one()
    assert b"HTTP/1.1 200 OK" in protocol_three.transport.buffer


async def test_http_pipelined_requests_count_individually(http_protocol_cls: HTTPProtocol):
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app, http_protocol_cls, limit_client_concurrency=1)

    # Pipelined requests on one connection are processed one at a time, each
    # acquiring and releasing its own slot.
    protocol.data_received(SIMPLE_GET_REQUEST)
    protocol.data_received(SIMPLE_GET_REQUEST)
    for _ in range(2):
        await protocol.loop.run_one()
        assert b"HTTP/1.1 200 OK" in protocol.transport.buffer
        protocol.transport.clear_buffer()


async def test_http_limit_concurrency_still_returns_503(http_protocol_cls: HTTPProtocol):
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app, http_protocol_cls, limit_concurrency=1, limit_client_concurrency=5)
    protocol.data_received(SIMPLE_GET_REQUEST)
    await protocol.loop.run_one()
    assert b"HTTP/1.1 503 Service Unavailable" in protocol.transport.buffer
    assert b"Service Unavailable" in protocol.transport.buffer


async def test_http_client_resolution_uses_proxy_headers(http_protocol_cls: HTTPProtocol):
    app = GatedApp()
    server_state = ServerState()
    kwargs: dict[str, Any] = {"limit_client_concurrency": 1, "forwarded_allow_ips": "127.0.0.1"}

    # The TCP peer is a trusted proxy; the client is the forwarded IP.
    protocol_one = get_connected_protocol(app, http_protocol_cls, server_state=server_state, **kwargs)
    protocol_one.data_received(get_request_with_xff("9.9.9.9"))
    task = asyncio.ensure_future(protocol_one.loop.run_one())
    await asyncio.sleep(0.05)
    assert app.calls == 1

    # The same forwarded client via another connection from the proxy is rejected.
    protocol_two = get_connected_protocol(app, http_protocol_cls, server_state=server_state, **kwargs)
    protocol_two.data_received(get_request_with_xff("9.9.9.9"))
    await protocol_two.loop.run_one()
    assert protocol_two.transport.buffer == EXPECTED_429_RESPONSE

    # The IPv4-mapped spelling of the same address is the same client.
    protocol_three = get_connected_protocol(app, http_protocol_cls, server_state=server_state, **kwargs)
    protocol_three.data_received(get_request_with_xff("::ffff:9.9.9.9"))
    await protocol_three.loop.run_one()
    assert protocol_three.transport.buffer == EXPECTED_429_RESPONSE

    # A different forwarded client is allowed.
    protocol_four = get_connected_protocol(app, http_protocol_cls, server_state=server_state, **kwargs)
    protocol_four.data_received(get_request_with_xff("8.8.8.8"))
    task_four = asyncio.ensure_future(protocol_four.loop.run_one())
    await asyncio.sleep(0.05)
    assert app.calls == 2

    app.gate.set()
    await task
    await task_four


async def test_http_proxy_headers_disabled_ignores_forwarded_for(http_protocol_cls: HTTPProtocol):
    app = GatedApp()
    server_state = ServerState()
    kwargs: dict[str, Any] = {"limit_client_concurrency": 1, "proxy_headers": False}

    # With proxy headers disabled, X-Forwarded-For is ignored and the TCP
    # peer is the client.
    protocol_one = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 1234), **kwargs
    )
    protocol_one.data_received(get_request_with_xff("9.9.9.9"))
    task = asyncio.ensure_future(protocol_one.loop.run_one())
    await asyncio.sleep(0.05)
    assert app.calls == 1

    protocol_two = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 5678), **kwargs
    )
    protocol_two.data_received(get_request_with_xff("8.8.8.8"))
    await protocol_two.loop.run_one()
    assert protocol_two.transport.buffer == EXPECTED_429_RESPONSE

    app.gate.set()
    await task


async def test_http_app_scope_client_mutation_does_not_move_slot(http_protocol_cls: HTTPProtocol):
    gate = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        scope["client"] = ("203.0.113.1", 0)  # type: ignore[typeddict-unknown-key]  # the app rewrites the client
        await gate.wait()
        response = Response("Hello, world", media_type="text/plain")
        await response(scope, receive, send)

    server_state = ServerState()
    protocol_one = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 1234), limit_client_concurrency=1
    )
    protocol_one.data_received(SIMPLE_GET_REQUEST)
    task = asyncio.ensure_future(protocol_one.loop.run_one())
    await asyncio.sleep(0.05)

    # The slot is still accounted to the client determined before the app ran.
    protocol_two = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("10.0.0.1", 5678), limit_client_concurrency=1
    )
    protocol_two.data_received(SIMPLE_GET_REQUEST)
    await protocol_two.loop.run_one()
    assert protocol_two.transport.buffer == EXPECTED_429_RESPONSE

    # ...and did not leak into the identity the app wrote into the scope.
    protocol_three = get_connected_protocol(
        app, http_protocol_cls, server_state=server_state, peername=("203.0.113.1", 1234), limit_client_concurrency=1
    )
    protocol_three.data_received(SIMPLE_GET_REQUEST)
    task_three = asyncio.ensure_future(protocol_three.loop.run_one())
    await asyncio.sleep(0.05)

    gate.set()
    await task
    await task_three


# Integration tests over a real server


async def test_server_http_client_limit_with_proxy_headers(http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    app = FirstCallGatedApp()
    config = Config(
        app=app,
        http=http_protocol_cls,
        ws="none",
        lifespan="off",
        port=unused_tcp_port,
        limit_client_concurrency=1,
    )
    url = f"http://127.0.0.1:{unused_tcp_port}"
    async with run_server(config):
        async with httpx.AsyncClient() as client:
            first = asyncio.create_task(client.get(url, headers={"X-Forwarded-For": "9.9.9.9"}))
            while app.calls == 0:
                await asyncio.sleep(0.01)

            # The same client, including alternative spellings of its address.
            response = await client.get(url, headers={"X-Forwarded-For": "9.9.9.9"})
            assert response.status_code == 429
            response = await client.get(url, headers={"X-Forwarded-For": "::ffff:9.9.9.9"})
            assert response.status_code == 429

            # A different client is served.
            response = await client.get(url, headers={"X-Forwarded-For": "8.8.8.8"})
            assert response.status_code == 200

            app.gate.set()
            response = await first
            assert response.status_code == 200

            # Once everything finished, the client may request again.
            response = await client.get(url, headers={"X-Forwarded-For": "9.9.9.9"})
            assert response.status_code == 200


class WebSocketGatedApp:
    """App that accepts the websocket and holds it open until the gate is released."""

    def __init__(self) -> None:
        self.connected = 0
        self.gate = asyncio.Event()

    async def __call__(self, scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.accept"})
            self.connected += 1
            await self.gate.wait()
            await send({"type": "websocket.close"})
        else:
            response = Response("Hello, world", media_type="text/plain")
            await response(scope, receive, send)


async def ws_handshake_response(url: str, headers: dict[str, str] | None = None) -> httpx.Response:
    request_headers = {
        "connection": "upgrade",
        "upgrade": "websocket",
        "sec-websocket-key": "x3JJHMbDL1EzLkh9GBhXDw==",
        "sec-websocket-version": "13",
    }
    if headers:
        request_headers.update(headers)
    async with httpx.AsyncClient() as client:
        return await client.get(url.replace("ws:", "http:"), headers=request_headers)


async def test_server_websocket_429_before_upgrade(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    app = WebSocketGatedApp()
    config = Config(
        app=app,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        port=unused_tcp_port,
        limit_client_concurrency=1,
    )
    url = f"ws://127.0.0.1:{unused_tcp_port}"
    http_url = url.replace("ws:", "http:")
    async with run_server(config):
        # The handshake only completes once the app accepted, so the slot is
        # already held here.
        async with websockets.client.connect(url) as websocket:
            assert app.connected == 1

            # The second handshake from the same client is refused with an
            # HTTP 429 before the upgrade, without calling the application.
            response = await ws_handshake_response(url)
            assert response.status_code == 429
            assert app.connected == 1

            # HTTP and WebSocket share the same allowance.
            async with httpx.AsyncClient() as client:
                response = await client.get(http_url)
            assert response.status_code == 429

            app.gate.set()
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await websocket.recv()

        # After the connection closed and the app exited, the slot is released.
        async with httpx.AsyncClient() as client:
            for _ in range(100):
                await asyncio.sleep(0.05)
                response = await client.get(http_url)
                if response.status_code == 200:
                    break
        assert response.status_code == 200


async def test_server_websocket_slot_held_during_cleanup(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    disconnected = asyncio.Event()
    allow_exit = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        if scope["type"] == "http":
            response = Response("Hello, world", media_type="text/plain")
            await response(scope, receive, send)
            return
        message = await receive()
        assert message["type"] == "websocket.connect"
        await send({"type": "websocket.accept"})
        message = await receive()
        assert message["type"] == "websocket.disconnect"
        disconnected.set()
        await allow_exit.wait()  # cleanup after the client went away

    config = Config(
        app=app,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        port=unused_tcp_port,
        limit_client_concurrency=1,
    )
    url = f"ws://127.0.0.1:{unused_tcp_port}"
    http_url = url.replace("ws:", "http:")
    async with run_server(config):
        websocket = await websockets.client.connect(url)
        await websocket.close()
        await asyncio.wait_for(disconnected.wait(), timeout=3)

        # The connection is gone, but the app is still cleaning up.
        async with httpx.AsyncClient() as client:
            response = await client.get(http_url)
            assert response.status_code == 429

            allow_exit.set()
            for _ in range(100):
                await asyncio.sleep(0.05)
                response = await client.get(http_url)
                if response.status_code == 200:
                    break
            assert response.status_code == 200


async def test_server_websocket_failed_upgrade_holds_slot_until_disconnect(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    close_sent = asyncio.Event()
    allow_exit = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        if scope["type"] == "websocket":
            # Reject the handshake, then take time to exit.
            await send({"type": "websocket.close"})
            close_sent.set()
            await allow_exit.wait()
        else:
            response = Response("Hello, world", media_type="text/plain")
            await response(scope, receive, send)

    config = Config(
        app=app,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        port=unused_tcp_port,
        limit_client_concurrency=1,
    )
    url = f"ws://127.0.0.1:{unused_tcp_port}"
    http_url = url.replace("ws:", "http:")
    async with run_server(config):
        handshake = asyncio.create_task(ws_handshake_response(url))
        await asyncio.wait_for(close_sent.wait(), timeout=3)

        # The upgrade failed with a 403, but the app call has not exited yet:
        # the slot is still held.
        response = await handshake
        assert response.status_code == 403
        async with httpx.AsyncClient() as client:
            response = await client.get(http_url)
            assert response.status_code == 429

            # Once the app exits and the connection is gone, the slot is released.
            allow_exit.set()
            for _ in range(100):
                await asyncio.sleep(0.05)
                response = await client.get(http_url)
                if response.status_code == 200:
                    break
            assert response.status_code == 200


async def test_server_websocket_client_resolution_with_proxy_headers(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    app = WebSocketGatedApp()
    config = Config(
        app=app,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        port=unused_tcp_port,
        limit_client_concurrency=1,
    )
    url = f"ws://127.0.0.1:{unused_tcp_port}"
    http_url = url.replace("ws:", "http:")
    async with run_server(config):
        async with websockets.client.connect(url, extra_headers={"x-forwarded-for": "9.9.9.9"}):
            assert app.connected == 1

            # A second handshake from the same forwarded client is refused.
            response = await ws_handshake_response(url, headers={"x-forwarded-for": "9.9.9.9"})
            assert response.status_code == 429

            async with httpx.AsyncClient() as client:
                # The same forwarded client is rejected...
                response = await client.get(http_url, headers={"X-Forwarded-For": "9.9.9.9"})
                assert response.status_code == 429
                # ...while the proxy's own address is a different client.
                response = await client.get(http_url)
                assert response.status_code == 200

            app.gate.set()
