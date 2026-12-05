from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from typing import TYPE_CHECKING, Callable, Union

from uvicorn.middleware.proxy_headers import _TrustedHosts, resolve_forwarded_client_host

if TYPE_CHECKING:
    from uvicorn.config import Config
    from uvicorn.server import ServerState

# The client identity used for accounting: a normalized IP address, or `None`
# for the bucket shared by all requests without a usable IP address.
ClientKey = Union[ipaddress.IPv4Address, ipaddress.IPv6Address, None]


def normalize_client_ip(host: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Normalize an IP literal for client accounting.

    Returns `None` unless `host` is a valid IP literal without a scope id.
    Different spellings of the same address normalize to the same value, and
    IPv4-mapped IPv6 addresses normalize to their IPv4 form. The result is
    only used for counting; the scope is never modified.
    """
    if not host:
        return None
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.scope_id is not None:
            return None
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
    return addr


def resolve_client_key(
    client: tuple[str, int] | None,
    headers: Iterable[tuple[bytes, bytes]],
    trusted_hosts: _TrustedHosts | None,
) -> ClientKey:
    """Determine the client identity used for per-client concurrency accounting.

    `client` is the TCP peer and `headers` the request headers, as placed into
    the ASGI scope. When `trusted_hosts` is given, Uvicorn's trusted proxy
    rules are applied first, so the client matches the `scope["client"]` the
    application will see. If the resolved host is not a usable IP literal the
    TCP peer IP is used instead, and if that is not usable either, `None` is
    returned: all such requests share a single bucket.
    """
    host: str | None = None
    if trusted_hosts is not None:
        host = resolve_forwarded_client_host(client, headers, trusted_hosts)
    if host is None and client is not None:
        host = client[0]
    key = normalize_client_ip(host)
    if key is None and client is not None:
        key = normalize_client_ip(client[0])
    return key


class ClientConcurrencyPermit:
    """One acquired per-client concurrency slot.

    The slot is only released once *both* the ASGI application call has
    exited (`app_exited`, whether it returned, raised, or was cancelled) and
    the protocol exchange has finished (`exchange_finished`). Until then the
    slot keeps counting against the client's limit.
    """

    def __init__(self, limiter: ClientConcurrencyLimiter, key: ClientKey) -> None:
        self.limiter = limiter
        self.key = key
        self.released = False
        self.on_release: Callable[[ClientConcurrencyPermit], None] | None = None
        self._app_exited = False
        self._exchange_finished = False

    def app_exited(self) -> None:
        self._app_exited = True
        self._maybe_release()

    def exchange_finished(self) -> None:
        self._exchange_finished = True
        self._maybe_release()

    def _maybe_release(self) -> None:
        if self.released or not (self._app_exited and self._exchange_finished):
            return
        self.released = True
        self.limiter._release(self.key)
        if self.on_release is not None:
            self.on_release(self)


class ClientConcurrencyLimiter:
    """Per-server accounting of per-client concurrency slots.

    A single instance is shared by the HTTP and WebSocket protocol instances
    of one server, so both draw from the same per-client allowance.
    """

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._counts: dict[ClientKey, int] = {}

    def acquire(self, key: ClientKey) -> ClientConcurrencyPermit | None:
        """Take a slot for `key`, or return `None` if the limit is reached."""
        used = self._counts.get(key, 0)
        if used >= self.limit:
            return None
        self._counts[key] = used + 1
        return ClientConcurrencyPermit(self, key)

    def _release(self, key: ClientKey) -> None:
        remaining = self._counts.get(key, 0) - 1
        if remaining > 0:
            self._counts[key] = remaining
        else:
            self._counts.pop(key, None)

    def usage(self, key: ClientKey) -> int:
        """Number of slots currently held by `key`."""
        return self._counts.get(key, 0)


def get_client_concurrency_limiter(server_state: ServerState, config: Config) -> ClientConcurrencyLimiter | None:
    """Return the limiter shared by all protocol instances of a server.

    The limiter is created lazily on first use and stored on the server
    state, so that every `Server` keeps its own per-client counts.
    """
    if config.limit_client_concurrency is None:
        return None
    limiter = server_state.client_concurrency_limiter
    if limiter is None:
        limiter = ClientConcurrencyLimiter(config.limit_client_concurrency)
        server_state.client_concurrency_limiter = limiter
    return limiter


def get_client_concurrency_trusted_hosts(config: Config) -> _TrustedHosts | None:
    """Trusted hosts used to resolve the client, or `None` when the proxy
    headers middleware is disabled and the TCP peer is the client."""
    if config.proxy_headers:
        return _TrustedHosts(config.forwarded_allow_ips)
    return None
