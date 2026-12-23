"""The limits of ``tivu-auth`` on login attempts and on mails."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any

import pytest
from tivu.core import FrozenClock
from tivu.hosting import MiddlewareStack, TrustedProxiesMiddleware
from tivu.mail import MailModule, MemoryMailTransport
from tivu.rate import MemoryRateLimitBackend, RateLimitDecision, RateLimitModule
from tivu.testing import AsyncTestApp

from tivu_auth import AccountRoutes, AuthConfig, AuthModule
from tivu_users.tests.conftest import EMAIL, PASSWORD, MakeApp

MINUTE = timedelta(minutes=1)


def _behind_a_proxy(stack: MiddlewareStack) -> None:
    stack.prepend(TrustedProxiesMiddleware, trusted_proxies=["127.0.0.1"])


def _auth(routes: AccountRoutes | None = None, **limits: Any) -> AuthModule:
    return AuthModule(config=AuthConfig(**limits), routes=routes)


async def _login(
    app: AsyncTestApp, address: str, *, email: str = EMAIL, password: str = "wrong"
) -> int:
    response = await app.post(
        "/api/auth/login",
        json={"email": email, "password": password},
        headers={"X-Forwarded-For": address},
    )
    if response.status_code == 429:
        assert int(response.headers["retry-after"]) >= 1
        assert response.json()["title"] == "Too Many Requests"
    return response.status_code


@pytest.mark.parametrize("email", [EMAIL, "nobody@example.com"])
async def test_one_address_is_stopped_and_the_user_is_not(
    make_app: MakeApp, clock: FrozenClock, email: str
) -> None:
    auth = _auth(login_limit=(3, 10 * MINUTE), account_limit=(5, 60 * MINUTE))
    async with make_app(auth=auth, middleware=_behind_a_proxy) as app:
        statuses = [await _login(app, "10.0.0.1", email=email) for _ in range(20)]
        assert statuses == [401] * 3 + [429] * 17
        # The same address in other letters counts as the same account.
        assert await _login(app, "10.0.0.1", email=f" {email.upper()}") == 429
        expected = 200 if email == EMAIL else 401
        assert await _login(app, "10.0.0.2", email=email, password=PASSWORD) == expected
        clock.advance(10 * MINUTE)
        assert await _login(app, "10.0.0.1", email=email, password=PASSWORD) == expected


async def test_many_addresses_are_stopped_for_one_account(
    make_app: MakeApp, clock: FrozenClock
) -> None:
    auth = _auth(account_limit=(4, 60 * MINUTE))
    async with make_app(auth=auth, middleware=_behind_a_proxy) as app:
        statuses = [await _login(app, f"10.0.0.{n}") for n in range(6)]
        assert statuses == [401] * 4 + [429] * 2
        # Not for ever: the limit fills again with time.
        clock.advance(15 * MINUTE)
        assert await _login(app, "10.0.1.1", password=PASSWORD) == 200


async def test_one_address_is_stopped_across_accounts(make_app: MakeApp) -> None:
    async with make_app(auth=_auth(address_limit=(3, MINUTE)), middleware=_behind_a_proxy) as app:
        statuses = [await _login(app, "10.0.0.1", email=f"user{n}@example.com") for n in range(4)]
        assert statuses == [401, 401, 401, 429]
        assert await _login(app, "10.0.0.2") == 401


async def test_the_addresses_of_one_ipv6_network_count_together(make_app: MakeApp) -> None:
    async with make_app(auth=_auth(login_limit=(1, MINUTE)), middleware=_behind_a_proxy) as app:
        assert await _login(app, "2001:db8:1:2::1") == 401
        assert await _login(app, "2001:db8:1:2:ffff::2") == 429
        assert await _login(app, "2001:db8:1:3::1") == 401


async def test_a_login_that_succeeds_does_not_use_up_the_limit(make_app: MakeApp) -> None:
    async with make_app(auth=_auth(login_limit=(2, MINUTE))) as app:
        credentials = {"email": EMAIL, "password": PASSWORD}
        for _ in range(5):
            assert (await app.post("/api/auth/login", json=credentials)).status_code == 200


async def test_the_token_route_shares_the_limit(make_app: MakeApp) -> None:
    async with make_app(auth=_auth(login_limit=(1, MINUTE))) as app:
        wrong = {"email": EMAIL, "password": "wrong"}
        assert (await app.post("/api/auth/token", json=wrong)).status_code == 401
        assert (await app.post("/api/auth/login", json=wrong)).status_code == 429
        assert (await app.post("/api/auth/token", json=wrong)).status_code == 429


_MAIL_PATHS = ["/password-reset", "/verify-email/send", "/signup"]


@asynccontextmanager
async def _asking(make_app: MakeApp, email: str) -> AsyncGenerator[Callable[..., Awaitable[int]]]:
    routes = AccountRoutes(base_url="https://app.example.com", signup=True)
    async with make_app(
        auth=_auth(routes),
        modules=[MailModule(transport=MemoryMailTransport())],
        middleware=_behind_a_proxy,
    ) as app:

        async def ask(path: str, address: str, *, to: str = email) -> int:
            response = await app.post(
                f"/api/auth{path}", json={"email": to}, headers={"X-Forwarded-For": address}
            )
            return response.status_code

        yield ask


@pytest.mark.parametrize("email", [EMAIL, "nobody@example.com"])
async def test_mails_to_one_address_are_limited_for_each_kind(
    make_app: MakeApp, email: str
) -> None:
    async with _asking(make_app, email) as ask:
        for path in _MAIL_PATHS:
            statuses = [await ask(path, f"10.0.0.{n}") for n in range(4)]
            assert statuses == [202, 202, 202, 429], path
        assert await ask("/password-reset", "10.0.1.1", to=f" {email.upper()} ") == 429


@pytest.mark.parametrize("path", _MAIL_PATHS)
async def test_one_client_cannot_use_up_the_mails_of_an_address(
    make_app: MakeApp, path: str
) -> None:
    async with _asking(make_app, EMAIL) as ask:
        statuses = [await ask(path, "10.0.0.1") for _ in range(10)]
        assert statuses == [202] * 2 + [429] * 8
        assert await ask(path, "10.0.0.2") == 202


@pytest.mark.parametrize("path", ["/password-reset/confirm", "/signup/confirm", "/verify-email"])
async def test_the_confirm_routes_are_limited_by_address(make_app: MakeApp, path: str) -> None:
    routes = AccountRoutes(base_url="https://app.example.com", signup=True)
    async with make_app(
        auth=_auth(routes, address_limit=(2, MINUTE)),
        modules=[MailModule(transport=MemoryMailTransport())],
    ) as app:
        body = {"token": "x", "query": "x", "name": "x", "password": "long-enough"}
        statuses = [(await app.post(f"/api/auth{path}", json=body)).status_code for _ in range(3)]
        assert statuses == [400, 400, 429]


async def test_the_limiter_of_the_app_is_used(make_app: MakeApp) -> None:
    class _Recording(MemoryRateLimitBackend):
        keys: list[str]

        async def hit(self, key: str, *, limit: int, window: timedelta) -> RateLimitDecision:
            self.keys.append(key)
            return await super().hit(key, limit=limit, window=window)

    backend = _Recording()
    backend.keys = []
    async with make_app(modules=[RateLimitModule(backend=backend)]) as app:
        await app.post("/api/auth/login", json={"email": EMAIL, "password": PASSWORD})
        assert backend.keys
        assert all(key.startswith("tivu_auth:") and "@" not in key for key in backend.keys)


@pytest.mark.parametrize("path", ["/api/auth/login", "/api/auth/token"])
async def test_a_nul_in_the_email_is_a_wrong_password(make_app: MakeApp, path: str) -> None:
    async with make_app() as app:  # PostgreSQL takes no NUL in a query
        body = {"email": f"\x00{EMAIL}", "password": PASSWORD}
        assert (await app.post(path, json=body)).status_code == 401


async def test_a_token_name_with_a_nul_is_refused(make_app: MakeApp) -> None:
    async with make_app() as app:
        body = {"email": EMAIL, "password": PASSWORD, "name": "a\x00b"}
        assert (await app.post("/api/auth/token", json=body)).status_code == 422
