"""Limits on login attempts and on the other requests that anyone can send."""

from __future__ import annotations

from hashlib import sha256
from ipaddress import IPv6Address, ip_address, ip_network

from fastapi import Request
from tivu.rate import RateLimiter

from tivu_auth.service import AuthConfig, Limit


def _client(request: Request) -> str:
    """Return the client address to count. An IPv6 client has a whole /64 network."""
    host = request.client.host if request.client else "unknown"
    try:
        address = ip_address(host)
    except ValueError:
        return host
    if isinstance(address, IPv6Address):
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ip_network((int(address), 64), strict=False))
    return host


def _account(email: str) -> str:
    # A hash, so that a shared limiter backend holds no addresses and no long keys.
    text = email.strip().lower()
    return sha256(text.encode(errors="surrogatepass")).hexdigest()[:32]


class AuthLimits:
    """Counts requests by client address and by account, with tivu's rate limiter.

    A request that is refused does not count. The order of the counters matters: an
    address that is already stopped for an account adds nothing to that account, so
    one client cannot use up the limit that protects the user.
    """

    __slots__ = ("_config", "_limiter")

    def __init__(self, limiter: RateLimiter, config: AuthConfig) -> None:
        self._limiter = limiter
        self._config = config

    async def _hit(self, key: str, limit: Limit) -> None:
        await self._limiter.enforce(f"tivu_auth:{key}", limit=limit[0], window=limit[1])

    async def request(self, action: str, request: Request) -> None:
        """Count a request by client address, or raise HTTP 429."""
        await self._hit(f"{action}:{_client(request)}", self._config.address_limit)

    async def login(self, request: Request, email: str) -> None:
        await self.request("login", request)
        await self._hit(self._pair(request, email), self._config.login_limit)
        await self._hit(f"account:{_account(email)}", self._config.account_limit)

    async def logged_in(self, request: Request, email: str) -> None:
        """Forget the failures of this address for this account after a good password."""
        await self._limiter.reset(f"tivu_auth:{self._pair(request, email)}")

    async def mail(self, action: str, request: Request, email: str) -> None:
        """Count a request that sends a mail, by client and by the address it names."""
        await self.request(action, request)
        await self._hit(f"mail:{_account(email)}", self._config.mail_limit)

    def _pair(self, request: Request, email: str) -> str:
        return f"login:{_client(request)}:{_account(email)}"
