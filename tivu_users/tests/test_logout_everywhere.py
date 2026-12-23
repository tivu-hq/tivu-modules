"""Log out everywhere without a password change."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from tivu.core import TivuError
from tivu.db import Database, Migrator
from tivu.support import HttpError
from tivu.testing import AsyncTestApp

from tivu_auth import AuthService, SessionEnder
from tivu_users import DatabaseUserProvider, users_migrations
from tivu_users.tests.conftest import EMAIL, PASSWORD, MakeApp

_CREDENTIALS = {"email": EMAIL, "password": PASSWORD}


async def _me(app: AsyncTestApp, headers: dict[str, str] | None = None) -> int:
    return (await app.get("/api/auth/me", headers=headers)).status_code


async def test_sessions_tokens_and_reset_links_end(make_app: MakeApp) -> None:
    async with make_app() as app:
        auth = app.container.get(AuthService)
        users = app.container.get(DatabaseUserProvider)
        assert isinstance(users, SessionEnder)
        assert (await app.post("/api/auth/login", json=_CREDENTIALS)).status_code == 200
        token = (await app.post("/api/auth/token", json=_CREDENTIALS)).json()["access_token"]
        bearer = {"Authorization": f"Bearer {token}"}
        user = await users.find_by_email(EMAIL)
        assert user is not None
        reset = await auth.create_password_reset_token(user.id)
        assert reset is not None
        assert await _me(app) == 200
        assert await _me(app, bearer) == 200

        assert await auth.logout_everywhere(user.id)

        assert await _me(app) == 401
        assert await _me(app, bearer) == 401
        assert await auth.list_api_tokens(user.id) == []
        with pytest.raises(HttpError):
            await auth.reset_password(reset, "new-password")
        # The password is the same.
        assert (await app.post("/api/auth/login", json=_CREDENTIALS)).status_code == 200
        assert await _me(app) == 200

        assert not await auth.logout_everywhere("no-such-user")


async def test_a_reset_that_runs_during_it_changes_nothing(make_app: MakeApp) -> None:
    async with make_app() as app:
        users = app.container.get(DatabaseUserProvider)
        user = await users.find_by_email(EMAIL)
        assert user is not None
        stamp = user.to_identity().auth_stamp
        assert stamp is not None

        assert await users.log_out_everywhere(user.id)

        assert not await users.replace_password(user.id, "new-password", auth_stamp=stamp)


async def test_it_needs_a_provider_that_can(make_app: MakeApp) -> None:
    async with make_app() as app:
        auth = app.container.get(AuthService)
        provider = app.container.get(DatabaseUserProvider)

        class _NoLogout:
            find_by_id = provider.find_by_id
            find_by_credentials = provider.find_by_credentials

        other = AuthService(_NoLogout(), auth._encrypter, auth._url_signer)
        with pytest.raises(TivuError, match="log_out_everywhere"):
            await other.logout_everywhere("u")


async def test_users_from_before_the_upgrade_are_kept(make_app: MakeApp) -> None:
    async with make_app() as app:
        database = app.container.get(Database)
        await Migrator(database, ()).fresh()
        await Migrator(database, users_migrations()[:1]).migrate()
        moment = {"created_at": sa.DateTime(timezone=True)}
        await (
            database.table("tivu_users")
            .with_types(moment)
            .insert(
                {
                    "id": "old",
                    "email": "old@example.com",
                    "name": "Old",
                    "password_hash": "hash",
                    "created_at": datetime(2026, 1, 1, tzinfo=UTC),
                }
            )
        )

        await Migrator(database, users_migrations()).migrate()

        users = app.container.get(DatabaseUserProvider)
        user = await users.get_user("old")
        assert user is not None
        assert (user.email, user.auth_nonce) == ("old@example.com", "")
        assert await users.log_out_everywhere("old")
