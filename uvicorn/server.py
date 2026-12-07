from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import platform
import signal
import socket
import ssl
import sys
import threading
import time
from collections.abc import Coroutine, Generator, Sequence
from email.utils import formatdate
from types import FrameType
from typing import TYPE_CHECKING, Any, Union

import click

from uvicorn.config import Config, create_ssl_context

if TYPE_CHECKING:
    from uvicorn.protocols.http.h11_impl import H11Protocol
    from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol
    from uvicorn.protocols.websockets.websockets_impl import WebSocketProtocol
    from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol
    from uvicorn.protocols.websockets.wsproto_impl import WSProtocol

    Protocols = Union[H11Protocol, HttpToolsProtocol, WSProtocol, WebSocketProtocol, WebSocketsSansIOProtocol]

HANDLED_SIGNALS = (
    signal.SIGINT,  # Unix signal 2. Sent by Ctrl+C.
    signal.SIGTERM,  # Unix signal 15. Sent by `kill <pid>`.
)
if sys.platform == "win32":  # pragma: py-not-win32
    HANDLED_SIGNALS += (signal.SIGBREAK,)  # Windows signal 21. Sent by Ctrl+Break.

logger = logging.getLogger("uvicorn.error")


class ServerState:
    """
    Shared servers state that is available between all protocol instances.
    """

    def __init__(self) -> None:
        self.total_requests = 0
        self.connections: set[Protocols] = set()
        self.tasks: set[asyncio.Task[None]] = set()
        self.default_headers: list[tuple[bytes, bytes]] = []


class Server:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.server_state = ServerState()

        self.started = False
        self.should_exit = False
        self.force_exit = False
        self.last_notified = 0.0

        self._captured_signals: list[int] = []

        # Listener servers created by the current `serve()` invocation. It is
        # populated by `startup()`; initialise it here so `shutdown()` is
        # safe even if it is reached before startup has finished.
        self.servers: list[asyncio.base_events.Server] = []
        # The sockets (if any) the host handed to `serve()`, captured so a
        # later `shutdown()` call without explicit sockets still closes them.
        self._served_sockets: list[socket.socket] | None = None
        # `create_server`/`create_unix_server` calls running as tracked tasks
        # so that cancellation mid-creation cannot orphan a listening socket.
        self._server_creation_tasks: set[asyncio.Task[Any]] = set()

        # Coordination and idempotency state for the single shutdown sequence.
        self._shutdown_lock: asyncio.Lock | None = None
        self._shutdown_finished = False
        self._listeners_closed = False
        self._connections_notified = False
        self._lifespan_shutdown_sent = False

        # TLS certificate rotation state. Only used when the config enables
        # `ssl_reload`. `_tls_front_context` is the SSL context shared by all
        # the listening sockets; its SNI callback routes every new handshake
        # to `_tls_context`, the context of the currently effective generation.
        self._tls_lock = threading.Lock()
        self._tls_front_context: ssl.SSLContext | None = None
        self._tls_context: ssl.SSLContext | None = None
        self._tls_ca_cadata: str | None = None
        self._tls_generation: int | None = None

    @property
    def tls_generation(self) -> int | None:
        """
        The generation of the TLS certificate currently in effect.

        It is `0` once the server is ready with the startup certificate and
        key, a positive integer after a successful `reload_tls()` call, and
        `None` when TLS reloading is not enabled, the server is not ready
        yet, or shutdown has begun.
        """
        return self._tls_generation

    async def reload_tls(
        self,
        certfile: str | os.PathLike[str],
        keyfile: str | os.PathLike[str],
        *,
        generation: int,
    ) -> None:
        """
        Rotate the TLS certificate and private key without restarting.

        The new certificate and key take effect together, only for new TLS
        handshakes, and only on this server: listening sockets, the ASGI
        application and established HTTPS connections are left untouched.

        The TLS protocol version, client certificate verification, CA trust
        and ciphers from startup are reused; the CA file is not read again.

        :param certfile: Path to a PEM file with the new certificate chain.
        :param keyfile: Path to a PEM file with the new unencrypted private key.
        :param generation: A positive integer identifying the new material.
            It must be greater than the generation currently in effect.
            Concurrent reloads may skip numbers, but the effective generation
            only ever increases.
        :raises RuntimeError: If TLS reloading is not enabled, the server is
            not ready yet, or shutdown has begun.
        :raises ValueError: If `generation` is not a positive integer
            (booleans excluded), or is not greater than the current generation.
        :raises OSError: If the files cannot be opened, the PEM data cannot
            be loaded, or the certificate and private key do not match.
            Failed calls leave the certificate and the generation unchanged.
        """
        with self._tls_lock:
            if self._tls_front_context is None or self._tls_generation is None:
                raise RuntimeError(
                    "TLS reload is not available: the server was not configured "
                    "with 'ssl_reload=True', is not ready yet, or is shutting down."
                )
            if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
                raise ValueError(f"'generation' must be a positive integer, got {generation!r}.")
            if generation <= self._tls_generation:
                raise ValueError(
                    f"'generation' must be greater than the current generation "
                    f"{self._tls_generation}, got {generation}."
                )
            context = self._load_tls_context(certfile, keyfile)
            self._tls_context = context
            self._tls_generation = generation

    def _tls_sni_callback(
        self,
        sslobj: ssl.SSLObject | ssl.SSLSocket,
        server_name: str | None,
        context: ssl.SSLContext,
    ) -> None:
        # Called during every new TLS handshake on the front context, with or
        # without SNI. Route the handshake to the context of the generation
        # that is effective at this moment.
        current = self._tls_context
        if current is not None and sslobj.context is not current:
            sslobj.context = current

    def _load_tls_context(
        self,
        certfile: str | os.PathLike[str],
        keyfile: str | os.PathLike[str] | None,
        password: str | None = None,
    ) -> ssl.SSLContext:
        config = self.config
        context = create_ssl_context(
            certfile=certfile,
            keyfile=keyfile,
            password=password,
            ssl_version=config.ssl_version,
            cert_reqs=config.ssl_cert_reqs,
            ca_certs=None,
            ciphers=config.ssl_ciphers,
        )
        if self._tls_ca_cadata is not None:
            # Reuse the CA certificates read at startup instead of
            # reading the CA file again.
            context.load_verify_locations(cadata=self._tls_ca_cadata)
        return context

    def _setup_tls_reload(self) -> ssl.SSLContext:
        config = self.config
        assert config.ssl_certfile is not None
        if config.ssl_ca_certs is not None:
            with open(config.ssl_ca_certs) as file:
                self._tls_ca_cadata = file.read()
        context = self._load_tls_context(config.ssl_certfile, config.ssl_keyfile, config.ssl_keyfile_password)
        context.sni_callback = self._tls_sni_callback
        self._tls_front_context = context
        self._tls_context = context
        return context

    def run(self, sockets: list[socket.socket] | None = None) -> None:
        self.config.setup_event_loop()
        return asyncio.run(self.serve(sockets=sockets))

    async def serve(self, sockets: list[socket.socket] | None = None) -> None:
        with self.capture_signals():
            await self._serve(sockets)

    async def _serve(self, sockets: list[socket.socket] | None = None) -> None:
        process_id = os.getpid()

        self._served_sockets = sockets
        config = self.config
        if not config.loaded:
            config.load()

        self.lifespan = config.lifespan_class(config)

        message = "Started server process [%d]"
        color_message = "Started server process [" + click.style("%d", fg="cyan") + "]"
        logger.info(message, process_id, extra={"color_message": color_message})

        try:
            await self.startup(sockets=sockets)
            if self.should_exit:
                return
            await self.main_loop()
            await self.shutdown(sockets=sockets)
        except asyncio.CancelledError:
            # The task running `serve()` was cancelled by its owner (for
            # example `task = asyncio.create_task(server.serve(...))` followed
            # by `task.cancel()`). A bare cancellation would skip `shutdown()`
            # and leave listening sockets, accepted connections and the ASGI
            # lifespan call in the loop. Run the full completion sequence to
            # the end - tolerating further cancellation requests - and only
            # then let the CancelledError reach the awaiter.
            self.should_exit = True
            await self._shutdown_after_cancellation(sockets)
            raise

        message = "Finished server process [%d]"
        color_message = "Finished server process [" + click.style("%d", fg="cyan") + "]"
        logger.info(message, process_id, extra={"color_message": color_message})

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await self.lifespan.startup()
        if self.lifespan.should_exit:
            self.should_exit = True
            return

        config = self.config

        def create_protocol(
            _loop: asyncio.AbstractEventLoop | None = None,
        ) -> asyncio.Protocol:
            return config.http_protocol_class(  # type: ignore[call-arg]
                config=config,
                server_state=self.server_state,
                app_state=self.lifespan.state,
                _loop=_loop,
            )

        loop = asyncio.get_running_loop()

        ssl_context = config.ssl
        if config.ssl is not None and config.ssl_reload:
            # TLS reloading is enabled: serve with this server's own front
            # context so that `reload_tls()` only affects this server.
            ssl_context = self._setup_tls_reload()

        listeners: Sequence[socket.SocketType]
        if sockets is not None:  # pragma: full coverage
            # Explicitly passed a list of open sockets.
            # We use this when the server is run from a Gunicorn worker.

            def _share_socket(
                sock: socket.SocketType,
            ) -> socket.SocketType:  # pragma py-not-win32
                # Windows requires the socket be explicitly shared across
                # multiple workers (processes).
                from socket import fromshare  # type: ignore[attr-defined]

                sock_data = sock.share(os.getpid())  # type: ignore[attr-defined]
                return fromshare(sock_data)

            self.servers = []
            for sock in sockets:
                is_windows = platform.system() == "Windows"
                if config.workers > 1 and is_windows:  # pragma: py-not-win32
                    sock = _share_socket(sock)  # type: ignore[assignment]
                server = await self._create_server(
                    loop.create_server(create_protocol, sock=sock, ssl=ssl_context, backlog=config.backlog)
                )
            listeners = sockets

        elif config.fd is not None:  # pragma: py-win32
            # Use an existing socket, from a file descriptor.
            sock = socket.fromfd(config.fd, socket.AF_UNIX, socket.SOCK_STREAM)
            server = await self._create_server(
                loop.create_server(create_protocol, sock=sock, ssl=ssl_context, backlog=config.backlog)
            )
            assert server.sockets is not None  # mypy
            listeners = server.sockets

        elif config.uds is not None:  # pragma: py-win32
            # Create a socket using UNIX domain socket.
            uds_perms = 0o666
            if os.path.exists(config.uds):
                uds_perms = os.stat(config.uds).st_mode  # pragma: full coverage
            server = await self._create_server(
                loop.create_unix_server(create_protocol, path=config.uds, ssl=ssl_context, backlog=config.backlog)
            )
            os.chmod(config.uds, uds_perms)
            assert server.sockets is not None  # mypy
            listeners = server.sockets

        else:
            # Standard case. Create a socket from a host/port pair.
            try:
                server = await self._create_server(
                    loop.create_server(
                        create_protocol,
                        host=config.host,
                        port=config.port,
                        ssl=ssl_context,
                        backlog=config.backlog,
                    )
                )
            except OSError as exc:
                logger.error(exc)
                await self.lifespan.shutdown()
                sys.exit(1)

            assert server.sockets is not None
            listeners = server.sockets

        if sockets is None:
            self._log_started_message(listeners)
        else:
            # We're most likely running multiple workers, so a message has already been
            # logged by `config.bind_socket()`.
            pass  # pragma: full coverage

        self.started = True
        if self._tls_front_context is not None:
            # The startup certificate and key are now in effect, as generation 0.
            self._tls_generation = 0

    async def _create_server(
        self,
        server_coro: Coroutine[Any, Any, asyncio.base_events.Server],
    ) -> asyncio.base_events.Server:
        """
        Create an asyncio server through a tracked task and register it.

        `loop.create_server()` suspends once after the server has started
        serving (its final `sleep(0)`). If the `serve()` task is cancelled in
        that window, awaiting the coroutine directly would abandon the freshly
        created `Server` with its accept reader still registered on the loop.
        Running the coroutine as a separate task lets the cancellation cleanup
        await it and close the resulting server.
        """
        creation = asyncio.create_task(server_coro)
        self._server_creation_tasks.add(creation)
        creation.add_done_callback(self._server_creation_tasks.discard)
        server = await creation
        self.servers.append(server)
        return server

    def _log_started_message(self, listeners: Sequence[socket.SocketType]) -> None:
        config = self.config

        if config.fd is not None:  # pragma: py-win32
            sock = listeners[0]
            logger.info(
                "Uvicorn running on socket %s (Press CTRL+C to quit)",
                sock.getsockname(),
            )

        elif config.uds is not None:  # pragma: py-win32
            logger.info("Uvicorn running on unix socket %s (Press CTRL+C to quit)", config.uds)

        else:
            addr_format = "%s://%s:%d"
            host = "0.0.0.0" if config.host is None else config.host
            if ":" in host:
                # It's an IPv6 address.
                addr_format = "%s://[%s]:%d"

            port = config.port
            if port == 0:
                port = listeners[0].getsockname()[1]

            protocol_name = "https" if config.ssl else "http"
            message = f"Uvicorn running on {addr_format} (Press CTRL+C to quit)"
            color_message = "Uvicorn running on " + click.style(addr_format, bold=True) + " (Press CTRL+C to quit)"
            logger.info(
                message,
                protocol_name,
                host,
                port,
                extra={"color_message": color_message},
            )

    async def main_loop(self) -> None:
        counter = 0
        should_exit = await self.on_tick(counter)
        while not should_exit:
            counter += 1
            counter = counter % 864000
            await asyncio.sleep(0.1)
            should_exit = await self.on_tick(counter)

    async def on_tick(self, counter: int) -> bool:
        # Update the default headers, once per second.
        if counter % 10 == 0:
            current_time = time.time()
            current_date = formatdate(current_time, usegmt=True).encode()

            if self.config.date_header:
                date_header = [(b"date", current_date)]
            else:
                date_header = []

            self.server_state.default_headers = date_header + self.config.encoded_headers

            # Callback to `callback_notify` once every `timeout_notify` seconds.
            if self.config.callback_notify is not None:
                if current_time - self.last_notified > self.config.timeout_notify:  # pragma: full coverage
                    self.last_notified = current_time
                    await self.config.callback_notify()

        # Determine if we should exit.
        if self.should_exit:
            return True

        max_requests = self.config.limit_max_requests
        if max_requests is not None and self.server_state.total_requests >= max_requests:
            logger.warning(f"Maximum request limit of {max_requests} exceeded. Terminating process.")
            return True

        return False

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        """
        Run the graceful shutdown sequence.

        Close every listening server (and the sockets the host passed to
        `serve()`), stop accepting new connections, ask existing connections
        to finish, wait for in-flight request tasks up to
        `config.timeout_graceful_shutdown`, cancel and await the rest, and
        then send `lifespan.shutdown` exactly once when startup completed.

        This method is idempotent and serialized: calling it again after the
        sequence finished is a no-op, and a call racing with the cancellation
        cleanup driven by `serve()` joins the same sequence.
        """
        if sockets is None:
            sockets = self._served_sockets

        lock = self._get_shutdown_lock()
        async with lock:
            if self._shutdown_finished:
                return
            await self._run_shutdown_stages(sockets)
            self._shutdown_finished = True

    def _get_shutdown_lock(self) -> asyncio.Lock:
        if self._shutdown_lock is None:
            self._shutdown_lock = asyncio.Lock()
        return self._shutdown_lock

    async def _shutdown_after_cancellation(self, sockets: list[socket.socket] | None) -> None:
        """
        Finish the cleanup that cancelling the `serve()` task requires and
        wait for it to complete, even if the task is cancelled again while
        the cleanup is running.
        """
        if getattr(self.lifespan, "startup_complete", False):
            # Startup was acknowledged: run the full, single shutdown
            # sequence (listeners, requests with the grace period, lifespan).
            cleanup = asyncio.create_task(self.shutdown(sockets))
        else:
            # Cancellation happened before `lifespan.startup.complete`: wait
            # for the application's lifespan call to exit without sending
            # `lifespan.shutdown`.
            cleanup = asyncio.create_task(self._shutdown_before_startup_complete(sockets))
        await self._await_cleanup_through_cancellation(cleanup)

    async def _await_cleanup_through_cancellation(self, cleanup: asyncio.Task[None]) -> None:
        while not cleanup.done():
            try:
                # `shield` ensures a further `cancel()` of the serve task only
                # interrupts this wait; the cleanup task itself keeps running.
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                # Either another cancellation of the serve task interrupted
                # the wait (cleanup still running), or the cleanup task itself
                # was cancelled. In both cases re-check the task state.
                continue
        if cleanup.cancelled():
            raise asyncio.CancelledError
        # Any exception raised by the cleanup sequence already propagated out
        # of `await asyncio.shield(cleanup)` above.

    async def _shutdown_before_startup_complete(self, sockets: list[socket.socket] | None) -> None:
        # Close whatever this invocation owns (normally nothing is listening
        # yet, but the host-provided sockets must still be released).
        await self._close_listeners(sockets)

        # The lifespan application call runs in its own task. Cancel it so
        # the application can run its cancellation cleanup, then wait for the
        # call to exit. No `lifespan.shutdown` is ever sent in this phase.
        lifespan_task = getattr(self.lifespan, "main_task", None)
        if lifespan_task is not None and not lifespan_task.done():
            lifespan_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await lifespan_task

    async def _close_listeners(self, sockets: list[socket.socket] | None) -> None:
        if self._listeners_closed:
            return
        self._listeners_closed = True

        # A listener creation that was interrupted by cancellation may still
        # be finishing. Wait for it and close the server it produced, which
        # removes the accept reader from the event loop and closes the socket.
        for creation in list(self._server_creation_tasks):
            if not creation.done():
                with contextlib.suppress(Exception, asyncio.CancelledError):
                    await creation
            if creation.done() and not creation.cancelled() and creation.exception() is None:
                server = creation.result()
                if server not in self.servers:
                    self.servers.append(server)

        # Stop accepting new connections. `Server.close()` also closes the
        # underlying sockets, including a host socket passed via `sock=`.
        for server in self.servers:
            server.close()
        for sock in sockets or []:
            with contextlib.suppress(OSError):
                sock.close()

    async def _run_shutdown_stages(self, sockets: list[socket.socket] | None) -> None:
        logger.info("Shutting down")

        # TLS reload is no longer available once shutdown has begun.
        self._tls_generation = None

        await self._close_listeners(sockets)

        # Request shutdown on all existing connections.
        if not self._connections_notified:
            self._connections_notified = True
            for connection in list(self.server_state.connections):
                connection.shutdown()
            await asyncio.sleep(0.1)

        # When 3.10 is not supported anymore, use `async with asyncio.timeout(...):`.
        try:
            await asyncio.wait_for(
                self._wait_tasks_to_complete(),
                timeout=self.config.timeout_graceful_shutdown,
            )
        except asyncio.TimeoutError:
            logger.error(
                "Cancel %s running task(s), timeout graceful shutdown exceeded",
                len(self.server_state.tasks),
            )
            pending_tasks = [task for task in list(self.server_state.tasks) if not task.done()]
            for task in pending_tasks:
                task.cancel(msg="Task cancelled, timeout graceful shutdown exceeded")
            # Wait for the cancelled request tasks to finish their exit
            # cleanup before the lifespan shutdown event is delivered.
            if pending_tasks:
                await asyncio.gather(*pending_tasks, return_exceptions=True)

        # Send the lifespan shutdown event, and wait for application shutdown.
        if not self.force_exit:
            if not self._lifespan_shutdown_sent:
                self._lifespan_shutdown_sent = True
                await self.lifespan.shutdown()
            else:
                # The shutdown message was already delivered by an attempt that
                # cancellation interrupted while awaiting the application's
                # reply; wait for that same shutdown to complete instead of
                # sending the message a second time.
                await self._wait_lifespan_shutdown_complete()

    async def _wait_lifespan_shutdown_complete(self) -> None:
        shutdown_event = getattr(self.lifespan, "shutdown_event", None)
        if shutdown_event is not None and not shutdown_event.is_set():
            await shutdown_event.wait()

    async def _wait_tasks_to_complete(self) -> None:
        # Wait for existing connections to finish sending responses.
        if self.server_state.connections and not self.force_exit:
            msg = "Waiting for connections to close. (CTRL+C to force quit)"
            logger.info(msg)
            while self.server_state.connections and not self.force_exit:
                await asyncio.sleep(0.1)

        # Wait for existing tasks to complete.
        if self.server_state.tasks and not self.force_exit:
            msg = "Waiting for background tasks to complete. (CTRL+C to force quit)"
            logger.info(msg)
            while self.server_state.tasks and not self.force_exit:
                await asyncio.sleep(0.1)

        for server in self.servers:
            await server.wait_closed()

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        # Signals can only be listened to from the main thread.
        if threading.current_thread() is not threading.main_thread():
            yield
            return
        # always use signal.signal, even if loop.add_signal_handler is available
        # this allows to restore previous signal handlers later on
        original_handlers = {sig: signal.signal(sig, self.handle_exit) for sig in HANDLED_SIGNALS}
        try:
            yield
        finally:
            for sig, handler in original_handlers.items():
                signal.signal(sig, handler)
        # If we did gracefully shut down due to a signal, try to
        # trigger the expected behaviour now; multiple signals would be
        # done LIFO, see https://stackoverflow.com/questions/48434964
        for captured_signal in reversed(self._captured_signals):
            signal.raise_signal(captured_signal)

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        self._captured_signals.append(sig)
        if self.should_exit and sig == signal.SIGINT:
            self.force_exit = True  # pragma: full coverage
        else:
            self.should_exit = True
