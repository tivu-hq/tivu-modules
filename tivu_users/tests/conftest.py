"""An app with ``tivu-users`` and ``tivu-auth`` on a real database."""

from __future__ import annotations

import os
from collections.abc import AsyncGenerator, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from tivu.core import Clock, Container, Env, FrozenClock, Module, ModuleMeta, compose
from tivu.db import DatabaseConfig, DatabaseModule, Migrator
from tivu.hosting import AppOptions
from tivu.security import Argon2Hasher, KeyRing, PasswordHasher, SecurityModule
from tivu.sessions import MemorySessionStore, SessionConfig, SessionModule
from tivu.testing import AsyncTestApp

from tivu_auth import AuthModule
from tivu_users import DatabaseUserProvider, UsersModule

EMAIL = "ada@example.com"
PASSWORD = "old-password"


class _Seed(Module):
    meta = ModuleMeta(name="seed", depends_on=("tivu_users",))

    async def on_startup(self, container: Container) -> None:
        # Empties the database first: PostgreSQL is shared by all tests.
        await container.get(Migrator).fresh()
        users = container.get(DatabaseUserProvider)
        await users.create_user(email=EMAIL, name="Ada", password=PASSWORD)


type MakeApp = Callable[..., AbstractAsyncContextManager[AsyncTestApp]]


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))


@pytest.fixture
def make_app(tmp_path: Path, clock: FrozenClock) -> MakeApp:
    # Set it to run these tests on PostgreSQL: every table of the database is dropped.
    url = os.environ.get("TIVU_MODULES_TEST_DATABASE_URL") or (
        f"sqlite+aiosqlite:///{tmp_path / 'app.db'}"
    )

    @asynccontextmanager
    async def make(
        *,
        auth: AuthModule | None = None,
        modules: Sequence[Module] = (),
        api_routes: Any = None,
        middleware: Any = None,
    ) -> AsyncGenerator[AsyncTestApp]:
        composition = compose(
            DatabaseModule(config=DatabaseConfig(url=url)),
            SecurityModule(),
            SessionModule(
                config=SessionConfig(cookie_name="sid", secure=False),
                store=MemorySessionStore(clock=clock),
            ),
            UsersModule(),
            auth or AuthModule(),
            *modules,
            _Seed(),
        )
        async with AsyncTestApp(
            composition,
            options=AppOptions(
                env=Env({"APP_KEY": KeyRing.generate()}),
                api_routes=api_routes,
                configure_middleware=middleware,
            ),
            overrides={
                Clock: clock,
                PasswordHasher: Argon2Hasher(time_cost=1, memory_cost=8192, parallelism=1),
            },
        ) as app:
            yield app

    return make
