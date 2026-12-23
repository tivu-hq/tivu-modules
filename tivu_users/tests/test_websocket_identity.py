"""``tivu_auth.websocket_identity`` reads who a websocket is, each time it is asked."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from fastapi import WebSocket
from tivu.core import Container, Env, Module, ModuleMeta, compose
from tivu.db import DatabaseConfig, DatabaseModule, Migrator
from tivu.hosting import AppOptions
from tivu.security import Argon2Hasher, KeyRing, PasswordHasher, SecurityModule
from tivu.sessions import MemorySessionStore, SessionConfig, SessionModule
from tivu.testing import TestApp

from tivu_auth import AuthModule, AuthService, websocket_identity
from tivu_users import DatabaseUserProvider, UsersModule

_CREDENTIALS = {"email": "ada@example.com", "password": "old-password"}


class _Seed(Module):
    meta = ModuleMeta(name="seed", depends_on=("tivu_users",))

    async def on_startup(self, container: Container) -> None:
        await container.get(Migrator).migrate()
        await container.get(DatabaseUserProvider).create_user(name="Ada", **_CREDENTIALS)


async def _who(websocket: WebSocket) -> None:
    await websocket.accept()
    async for _ in websocket.iter_text():
        identity = await websocket_identity(websocket)
        await websocket.send_text(identity.id if identity.is_authenticated else "nobody")


@contextmanager
def _app(tmp_path: Path) -> Generator[tuple[TestApp, str]]:
    app = TestApp(
        compose(
            DatabaseModule(config=DatabaseConfig(url=f"sqlite+aiosqlite:///{tmp_path / 'a.db'}")),
            SecurityModule(),
            SessionModule(
                config=SessionConfig(cookie_name="sid", secure=False), store=MemorySessionStore()
            ),
            UsersModule(),
            AuthModule(),
            _Seed(),
        ),
        options=AppOptions(env=Env({"APP_KEY": KeyRing.generate()})),
        overrides={PasswordHasher: Argon2Hasher(time_cost=1, memory_cost=8192, parallelism=1)},
    )
    app.app.add_api_websocket_route("/api/who", _who)
    with app:
        user = _call(app, app.container.get(DatabaseUserProvider).find_by_email, "ada@example.com")
        yield app, user.id


def _call(app: TestApp, function: Callable[..., Any], *args: Any) -> Any:
    """Run a coroutine function on the event loop of the app."""
    portal = app._client.portal
    assert portal is not None
    return portal.call(function, *args)


def _ask(socket: Any) -> str:
    socket.send_text("who")
    return socket.receive_text()


def _log_out(app: TestApp, user_id: str) -> None:
    assert app.post("/api/auth/logout").status_code == 200


def _log_out_everywhere(app: TestApp, user_id: str) -> None:
    assert _call(app, app.container.get(AuthService).logout_everywhere, user_id)


def _change_password(app: TestApp, user_id: str) -> None:
    _call(app, app.container.get(DatabaseUserProvider).update_password, user_id, "new-password")


def _deactivate(app: TestApp, user_id: str) -> None:
    async def run() -> None:
        await app.container.get(DatabaseUserProvider).update_user(user_id, is_active=False)

    _call(app, run)


def _revoke_tokens(app: TestApp, user_id: str) -> None:
    assert _call(app, app.container.get(AuthService).revoke_api_tokens, user_id) == 1


@pytest.mark.parametrize("end", [_log_out, _log_out_everywhere, _change_password, _deactivate])
def test_a_session_that_ended_is_nobody(
    tmp_path: Path, end: Callable[[TestApp, str], None]
) -> None:
    with _app(tmp_path) as (app, user_id):
        assert app.post("/api/auth/login", json=_CREDENTIALS).status_code == 200
        with app._client.websocket_connect("/api/who") as socket:
            assert _ask(socket) == user_id
            end(app, user_id)
            assert _ask(socket) == "nobody"


@pytest.mark.parametrize(
    "end", [_revoke_tokens, _log_out_everywhere, _change_password, _deactivate]
)
def test_an_api_token_that_ended_is_nobody(
    tmp_path: Path, end: Callable[[TestApp, str], None]
) -> None:
    with _app(tmp_path) as (app, user_id):
        token = app.post("/api/auth/token", json=_CREDENTIALS).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        with app._client.websocket_connect("/api/who", headers=headers) as socket:
            assert _ask(socket) == user_id
            end(app, user_id)
            assert _ask(socket) == "nobody"


@pytest.mark.parametrize(
    "headers", [{}, {"Cookie": "sid=unknown"}, {"Authorization": "Bearer unknown"}]
)
def test_without_a_login_it_is_nobody(tmp_path: Path, headers: dict[str, str]) -> None:
    with (
        _app(tmp_path) as (app, _user_id),
        app._client.websocket_connect("/api/who", headers=headers) as socket,
    ):
        assert _ask(socket) == "nobody"
