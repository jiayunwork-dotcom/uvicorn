import asyncio
import socket
import ssl

import httpx
import pytest

from tests.utils import run_server
from uvicorn.config import Config
from uvicorn.server import Server


async def app(scope, receive, send):
    assert scope["type"] == "http"
    await send({"type": "http.response.start", "status": 204, "headers": []})
    await send({"type": "http.response.body", "body": b"", "more_body": False})


@pytest.fixture
def tls_certificate_2(tls_certificate_authority):
    return tls_certificate_authority.issue_cert("localhost", "127.0.0.1", "::1")


@pytest.fixture
def tls_certificate_2_server_cert_path(tls_certificate_2):
    with tls_certificate_2.cert_chain_pems[0].tempfile() as cert_pem:
        yield cert_pem


@pytest.fixture
def tls_certificate_2_private_key_path(tls_certificate_2):
    with tls_certificate_2.private_key_pem.tempfile() as private_key:
        yield private_key


@pytest.fixture
def tls_certificate_der(tls_certificate) -> bytes:
    return ssl.PEM_cert_to_DER_cert(tls_certificate.cert_chain_pems[0].bytes().decode())


@pytest.fixture
def tls_certificate_2_der(tls_certificate_2) -> bytes:
    return ssl.PEM_cert_to_DER_cert(tls_certificate_2.cert_chain_pems[0].bytes().decode())


def make_ssl_reload_config(port: int, cert_path: str, key_path: str, **kwargs) -> Config:
    return Config(
        app=app,
        loop="asyncio",
        ssl_certfile=cert_path,
        ssl_keyfile=key_path,
        ssl_reload=True,
        port=port,
        **kwargs,
    )


async def get_served_cert_der(port: int, ssl_context: ssl.SSLContext, server_hostname="localhost") -> bytes:
    """Perform a TLS handshake against the server and return the certificate it presents."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ssl_context, server_hostname=server_hostname)
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        return ssl_object.getpeercert(binary_form=True)
    finally:
        writer.close()
        await writer.wait_closed()


def test_ssl_reload_config_flag():
    assert Config(app=app).ssl_reload is False
    assert Config(app=app, ssl_reload=True).ssl_reload is True


@pytest.mark.anyio
async def test_tls_generation_lifecycle(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)

    # Not ready yet: the generation is None and reloading is not possible.
    server = Server(config)
    assert server.tls_generation is None
    with pytest.raises(RuntimeError):
        await server.reload_tls(tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1)

    async with run_server(config) as server:
        # Once ready, the startup certificate is in effect as generation 0.
        assert server.tls_generation == 0
        async with httpx.AsyncClient(verify=tls_ca_ssl_context) as client:
            response = await client.get(f"https://127.0.0.1:{unused_tcp_port}")
        assert response.status_code == 204

    # Shutdown has begun: the generation is None again and reloading fails.
    assert server.tls_generation is None
    with pytest.raises(RuntimeError):
        await server.reload_tls(tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1)


@pytest.mark.anyio
async def test_reload_tls_not_enabled(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    # A server without `ssl_reload` starts and serves as usual.
    config = Config(
        app=app,
        loop="asyncio",
        ssl_certfile=tls_certificate_server_cert_path,
        ssl_keyfile=tls_certificate_private_key_path,
        port=unused_tcp_port,
    )
    async with run_server(config) as server:
        assert server.tls_generation is None
        with pytest.raises(RuntimeError):
            await server.reload_tls(
                tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1
            )
        async with httpx.AsyncClient(verify=tls_ca_ssl_context) as client:
            response = await client.get(f"https://127.0.0.1:{unused_tcp_port}")
        assert response.status_code == 204


@pytest.mark.anyio
async def test_reload_tls_requires_ssl(
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    unused_tcp_port: int,
):
    config = Config(app=app, loop="asyncio", ssl_reload=True, port=unused_tcp_port)
    async with run_server(config) as server:
        assert server.tls_generation is None
        with pytest.raises(RuntimeError):
            await server.reload_tls(
                tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1
            )
        async with httpx.AsyncClient() as client:
            response = await client.get(f"http://127.0.0.1:{unused_tcp_port}")
        assert response.status_code == 204


@pytest.mark.anyio
async def test_reload_tls(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_certificate_der,
    tls_certificate_2_der,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    async with run_server(config) as server:
        assert server.tls_generation == 0
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_der

        # A successful rotation returns None.
        assert (
            await server.reload_tls(  # type: ignore[func-returns-value]
                tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1
            )
            is None
        )
        assert server.tls_generation == 1
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_2_der

        async with httpx.AsyncClient(verify=tls_ca_ssl_context) as client:
            response = await client.get(f"https://127.0.0.1:{unused_tcp_port}")
        assert response.status_code == 204

        # Generations may skip numbers, as long as they increase.
        await server.reload_tls(tls_certificate_server_cert_path, tls_certificate_private_key_path, generation=5)
        assert server.tls_generation == 5
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_der


@pytest.mark.anyio
async def test_reload_tls_without_sni(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_certificate_der,
    tls_certificate_2_der,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    async with run_server(config) as server:
        # Connecting to an IP address does not send an SNI server name.
        seen_server_names = []
        front_context = server._tls_front_context
        assert front_context is not None
        sni_callback = front_context.sni_callback
        assert sni_callback is not None

        def record_server_name(sslobj, server_name, context):
            seen_server_names.append(server_name)
            return sni_callback(sslobj, server_name, context)

        front_context.sni_callback = record_server_name

        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context, server_hostname=None) == (
            tls_certificate_der
        )
        await server.reload_tls(tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1)
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context, server_hostname=None) == (
            tls_certificate_2_der
        )
        assert seen_server_names == [None, None]


@pytest.mark.anyio
async def test_reload_tls_with_multiple_sockets(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_certificate_der,
    tls_certificate_2_der,
    tls_ca_ssl_context,
):
    sockets = []
    for _ in range(2):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sockets.append(sock)
    ports = [sock.getsockname()[1] for sock in sockets]

    config = make_ssl_reload_config(0, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    async with run_server(config, sockets=sockets) as server:
        assert server.tls_generation == 0
        for port in ports:
            assert await get_served_cert_der(port, tls_ca_ssl_context) == tls_certificate_der

        await server.reload_tls(tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1)
        assert server.tls_generation == 1
        # The new certificate is served from every listening address.
        for port in ports:
            assert await get_served_cert_der(port, tls_ca_ssl_context) == tls_certificate_2_der


@pytest.mark.anyio
async def test_reload_tls_preserves_connections_and_app(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    lifespan_events = []

    async def counting_app(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                lifespan_events.append(message["type"])
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        else:
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b"", "more_body": False})

    config = Config(
        app=counting_app,
        loop="asyncio",
        ssl_certfile=tls_certificate_server_cert_path,
        ssl_keyfile=tls_certificate_private_key_path,
        ssl_reload=True,
        port=unused_tcp_port,
    )
    async with run_server(config) as server:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", unused_tcp_port, ssl=tls_ca_ssl_context, server_hostname="localhost"
        )
        writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        await writer.drain()
        response = await reader.readuntil(b"\r\n\r\n")
        assert response.startswith(b"HTTP/1.1 204")

        await server.reload_tls(tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1)

        # The connection established before the rotation still serves requests.
        writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        await writer.drain()
        response = await reader.readuntil(b"\r\n\r\n")
        assert response.startswith(b"HTTP/1.1 204")
        writer.close()
        await writer.wait_closed()

    # The ASGI application was not restarted.
    assert lifespan_events.count("lifespan.startup") == 1


@pytest.mark.anyio
async def test_reload_tls_only_affects_current_server(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_certificate_der,
    tls_certificate_2_der,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        other_port = sock.getsockname()[1]

    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    other_config = make_ssl_reload_config(
        other_port, tls_certificate_server_cert_path, tls_certificate_private_key_path
    )
    async with run_server(config) as server, run_server(other_config) as other_server:
        await server.reload_tls(tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1)

        assert server.tls_generation == 1
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_2_der
        assert other_server.tls_generation == 0
        assert await get_served_cert_der(other_port, tls_ca_ssl_context) == tls_certificate_der


@pytest.mark.anyio
async def test_reload_tls_concurrent(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_certificate_der,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    async with run_server(config) as server:
        results = await asyncio.gather(
            server.reload_tls(tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1),
            server.reload_tls(tls_certificate_server_cert_path, tls_certificate_private_key_path, generation=2),
        )
        assert results == [None, None]
        # The effective generation only increases, and stays paired with its certificate.
        assert server.tls_generation == 2
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_der


@pytest.mark.anyio
@pytest.mark.parametrize("generation", [0, -1, True, False, 1.5, "1", None])
async def test_reload_tls_invalid_generation(
    generation,
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_certificate_der,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    async with run_server(config) as server:
        with pytest.raises(ValueError):
            await server.reload_tls(
                tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=generation
            )
        # A failed call changes neither the certificate nor the generation.
        assert server.tls_generation == 0
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_der


@pytest.mark.anyio
async def test_reload_tls_generation_must_increase(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_certificate_2_der,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    async with run_server(config) as server:
        await server.reload_tls(tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=2)
        assert server.tls_generation == 2

        with pytest.raises(ValueError):
            await server.reload_tls(tls_certificate_server_cert_path, tls_certificate_private_key_path, generation=2)
        with pytest.raises(ValueError):
            await server.reload_tls(tls_certificate_server_cert_path, tls_certificate_private_key_path, generation=1)

        assert server.tls_generation == 2
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_2_der


@pytest.mark.anyio
async def test_reload_tls_missing_files(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_der,
    tls_ca_ssl_context,
    unused_tcp_port: int,
    tmp_path,
):
    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    async with run_server(config) as server:
        missing_cert = tmp_path / "missing-cert.pem"
        with pytest.raises(OSError):
            await server.reload_tls(missing_cert, tls_certificate_private_key_path, generation=1)

        missing_key = tmp_path / "missing-key.pem"
        with pytest.raises(OSError):
            await server.reload_tls(tls_certificate_server_cert_path, missing_key, generation=1)

        assert server.tls_generation == 0
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_der


@pytest.mark.anyio
async def test_reload_tls_invalid_pem(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_der,
    tls_ca_ssl_context,
    unused_tcp_port: int,
    tmp_path,
):
    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    async with run_server(config) as server:
        bad_pem = tmp_path / "bad.pem"
        bad_pem.write_text("this is not a PEM file")
        with pytest.raises(OSError):
            await server.reload_tls(bad_pem, tls_certificate_private_key_path, generation=1)

        assert server.tls_generation == 0
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_der


@pytest.mark.anyio
async def test_reload_tls_mismatched_key(
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_der,
    tls_ca_ssl_context,
    unused_tcp_port: int,
):
    config = make_ssl_reload_config(unused_tcp_port, tls_certificate_server_cert_path, tls_certificate_private_key_path)
    async with run_server(config) as server:
        # The second certificate does not match the startup private key.
        with pytest.raises(OSError):
            await server.reload_tls(tls_certificate_2_server_cert_path, tls_certificate_private_key_path, generation=1)

        assert server.tls_generation == 0
        assert await get_served_cert_der(unused_tcp_port, tls_ca_ssl_context) == tls_certificate_der


@pytest.mark.anyio
async def test_reload_tls_keeps_startup_tls_settings(
    tls_certificate_authority,
    tls_certificate_server_cert_path,
    tls_certificate_private_key_path,
    tls_certificate_2_server_cert_path,
    tls_certificate_2_private_key_path,
    tls_ca_certificate_pem_path,
    unused_tcp_port: int,
):
    # Client certificate verification and CA trust are reused across
    # rotations, and the CA file is not read again when rotating.
    client_cert = tls_certificate_authority.issue_cert("client")
    with client_cert.private_key_and_cert_chain_pem.tempfile() as client_pem:
        client_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        tls_certificate_authority.configure_trust(client_context)
        client_context.load_cert_chain(client_pem)

        no_cert_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        tls_certificate_authority.configure_trust(no_cert_context)

        config = make_ssl_reload_config(
            unused_tcp_port,
            tls_certificate_server_cert_path,
            tls_certificate_private_key_path,
            ssl_ca_certs=tls_ca_certificate_pem_path,
            ssl_cert_reqs=ssl.CERT_REQUIRED,
        )
        async with run_server(config) as server:
            async with httpx.AsyncClient(verify=client_context) as client:
                response = await client.get(f"https://127.0.0.1:{unused_tcp_port}")
                assert response.status_code == 204
            async with httpx.AsyncClient(verify=no_cert_context) as client:
                with pytest.raises(httpx.HTTPError):
                    await client.get(f"https://127.0.0.1:{unused_tcp_port}")

            # Rotating does not read the CA file again.
            with open(tls_ca_certificate_pem_path, "w") as file:
                file.write("not a PEM file anymore")
            await server.reload_tls(
                tls_certificate_2_server_cert_path, tls_certificate_2_private_key_path, generation=1
            )
            assert server.tls_generation == 1

            # Client certificates are still verified against the startup CA trust.
            async with httpx.AsyncClient(verify=client_context) as client:
                response = await client.get(f"https://127.0.0.1:{unused_tcp_port}")
                assert response.status_code == 204
            async with httpx.AsyncClient(verify=no_cert_context) as client:
                with pytest.raises(httpx.HTTPError):
                    await client.get(f"https://127.0.0.1:{unused_tcp_port}")
