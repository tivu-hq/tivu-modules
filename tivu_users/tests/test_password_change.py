"""What ends when the password of a ``tivu-users`` user changes, with ``tivu-auth``."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import pytest
from tivu.core import Container, Env, Module, ModuleMeta, compose
from tivu.db import DatabaseConfig, DatabaseModule, Migrator
from tivu.hosting import AppOptions, CurrentContext, Inject, Router
from tivu.security import Argon2Hasher, KeyRing, PasswordHasher, SecurityModule
from tivu.sessions import MemorySessionStore, SessionConfig, SessionModule, current_session
from tivu.support import HttpError
from tivu.testing import AsyncTestApp, TestApp

from tivu_auth import AuthModule, AuthService, PasswordReplacer
from tivu_users import DatabaseUserProvider, UsersModule

_EMAIL = "ada@example.com"


class _Seed(Module):
    meta = ModuleMeta(name="seed", depends_on=("tivu_users",))

    async def on_startup(self, container: Container) -> None:
        await container.get(Migrator).migrate()
        provider = container.get(DatabaseUserProvider)
        await provider.create_user(email=_EMAIL, name="Ada", password="old-password")


def _fast_hasher() -> Argon2Hasher:
    return Argon2Hasher(time_cost=1, memory_cost=8192, parallelism=1)


def _routes(router: Router) -> None:
    async def change_password(
        ctx: CurrentContext,
        keep: bool,
        auth: Annotated[AuthService, Inject(AuthService)],
        users: Annotated[DatabaseUserProvider, Inject(DatabaseUserProvider)],
    ) -> dict[str, str]:
        assert ctx.user_id is not None
        await users.update_password(ctx.user_id, "new-password")
        if keep:
            identity = await users.find_by_id(ctx.user_id)
            assert identity is not None
            auth.sign_in(current_session(), identity)
        return {}

    router.post("/password", change_password)


@contextmanager
def _app(tmp_path: Path, hasher: PasswordHasher | None = None) -> Generator[TestApp]:
    database = DatabaseConfig(url=f"sqlite+aiosqlite:///{tmp_path / 'app.db'}")
    session = SessionConfig(cookie_name="sid", secure=False)
    app = TestApp(
        compose(
            DatabaseModule(config=database),
            SecurityModule(),
            SessionModule(config=session, store=MemorySessionStore()),
            UsersModule(),
            AuthModule(),
            _Seed(),
        ),
        options=AppOptions(env=Env({"APP_KEY": KeyRing.generate()}), api_routes=_routes),
        overrides={PasswordHasher: hasher or _fast_hasher()},
    )
    with app:
        yield app


def _sign_in(client: TestApp, password: str = "old-password") -> tuple[str, dict[str, str]]:
    """Log in on a new device: return the session id and the headers of a new API token."""
    credentials = {"email": _EMAIL, "password": password}
    # An own Cookie header: an older session of this client stays.
    login = client.post("/api/auth/login", json=credentials, headers={"Cookie": "none=1"})
    assert login.status_code == 200
    sid = login.headers["set-cookie"].partition(";")[0].removeprefix("sid=")
    token = client.post("/api/auth/token", json=credentials).json()["access_token"]
    return sid, {"Authorization": f"Bearer {token}"}


def _status(client: TestApp, headers: dict[str, str] | None = None) -> int:
    return client.get("/api/auth/me", headers=headers).status_code


def _as_session(client: TestApp, sid: str) -> int:
    return _status(client, {"Cookie": f"sid={sid}"})


@pytest.mark.parametrize(("keep", "own_status"), [(True, 200), (False, 401)])
def test_a_password_change_ends_sessions_and_api_tokens(
    tmp_path: Path, keep: bool, own_status: int
) -> None:
    with _app(tmp_path) as client:
        other_sid, _ = _sign_in(client)
        _, headers = _sign_in(client)
        assert _as_session(client, other_sid) == 200
        assert _status(client) == 200
        assert _status(client, headers) == 200

        assert client.post(f"/api/password?keep={keep}").status_code == 200

        assert _status(client) == own_status
        assert _status(client, headers) == 401
        assert _as_session(client, other_sid) == 401

        # A new login works.
        _, headers = _sign_in(client, "new-password")
        assert _status(client) == 200
        assert _status(client, headers) == 200


async def _reset_token(app: TestApp | AsyncTestApp) -> tuple[AuthService, str, str]:
    users = app.container.get(DatabaseUserProvider)
    user = await users.find_by_email(_EMAIL)
    assert user is not None
    auth = app.container.get(AuthService)
    token = await auth.create_password_reset_token(user.id)
    assert token is not None
    return auth, user.id, token


async def test_a_reset_ends_every_reset_token_session_and_api_token(tmp_path: Path) -> None:
    with _app(tmp_path) as client:
        _, headers = _sign_in(client)
        auth, user_id, token = await _reset_token(client)
        _, _, second = await _reset_token(client)
        assert isinstance(client.container.get(DatabaseUserProvider), PasswordReplacer)

        assert await auth.reset_password(token, "new-password") == user_id

        for used in (token, second):
            with pytest.raises(HttpError) as refused:
                await auth.reset_password(used, "third-password")
            assert refused.value.status_code == 400
            with pytest.raises(HttpError):
                await auth.verify_password_reset_token(used)
        assert _status(client) == 401
        assert _status(client, headers) == 401
        _sign_in(client, "new-password")


@pytest.mark.parametrize("end", ["deactivate", "delete"])
async def test_a_user_who_may_not_log_in_cannot_reset(tmp_path: Path, end: str) -> None:
    with _app(tmp_path) as client:
        auth, user_id, token = await _reset_token(client)
        users = client.container.get(DatabaseUserProvider)
        user = await users.get_user(user_id)
        assert user is not None
        if end == "deactivate":
            await users.update_user(user_id, is_active=False)
        else:
            await users.delete_user(user_id)

        assert await auth.create_password_reset_token(user_id) is None
        with pytest.raises(HttpError):
            await auth.reset_password(token, "new-password")
        stamp = user.to_identity().auth_stamp
        assert stamp is not None
        assert not await users.replace_password(user_id, "new-password", auth_stamp=stamp)


class _MeetingHasher(Argon2Hasher):
    """Once ``meet`` is set, no hash is made until two requests want one."""

    def __init__(self) -> None:
        super().__init__(time_cost=1, memory_cost=8192, parallelism=1)
        self.meet: asyncio.Barrier | None = None

    async def hash(self, password: str) -> str:
        if self.meet is not None:
            async with asyncio.timeout(10):
                await self.meet.wait()
        return await super().hash(password)


async def test_two_resets_with_one_token_change_the_password_once(tmp_path: Path) -> None:
    database = DatabaseConfig(url=f"sqlite+aiosqlite:///{tmp_path / 'app.db'}")
    hasher = _MeetingHasher()
    async with AsyncTestApp(
        compose(
            DatabaseModule(config=database),
            SecurityModule(),
            SessionModule(),
            UsersModule(),
            AuthModule(),
            _Seed(),
        ),
        options=AppOptions(env=Env({"APP_KEY": KeyRing.generate()})),
        overrides={PasswordHasher: hasher},
    ) as app:
        auth, _user_id, token = await _reset_token(app)
        # Both requests have checked the token before either one writes.
        hasher.meet = asyncio.Barrier(2)

        results = await asyncio.gather(
            auth.reset_password(token, "first-password"),
            auth.reset_password(token, "second-password"),
            return_exceptions=True,
        )

        hasher.meet = None
        refused = [r for r in results if isinstance(r, HttpError)]
        assert len(refused) == 1
        assert refused[0].status_code == 400
        winner = "first-password" if refused[0] is results[1] else "second-password"
        users = app.container.get(DatabaseUserProvider)
        assert await users.find_by_credentials({"email": _EMAIL, "password": winner})


class _HookHasher(Argon2Hasher):
    """Runs ``before_hash`` in the next call of ``hash``."""

    def __init__(self) -> None:
        super().__init__(time_cost=1, memory_cost=8192, parallelism=1)
        self.before_hash: Callable[[], Awaitable[object]] | None = None

    async def hash(self, password: str) -> str:
        if self.before_hash is not None:
            hook, self.before_hash = self.before_hash, None
            await hook()
        return await super().hash(password)


async def test_a_user_deactivated_during_a_reset_keeps_the_password(tmp_path: Path) -> None:
    hasher = _HookHasher()
    with _app(tmp_path, hasher) as client:
        auth, user_id, token = await _reset_token(client)
        users = client.container.get(DatabaseUserProvider)
        # After the checks of the token and of the user, before the write.
        hasher.before_hash = lambda: users.update_user(user_id, is_active=False)

        with pytest.raises(HttpError):
            await auth.reset_password(token, "new-password")

        await users.update_user(user_id, is_active=True)
        assert await users.find_by_credentials({"email": _EMAIL, "password": "old-password"})
