"""API tokens of ``tivu-auth`` that are listed and revoked one by one."""

from __future__ import annotations

from datetime import timedelta
from hashlib import sha256

import pytest
from tivu.core import FrozenClock
from tivu.db import Database
from tivu.security import Encrypter, Identity
from tivu.testing import AsyncTestApp

from tivu_auth import AuthService
from tivu_users import DatabaseUserProvider
from tivu_users.tests.conftest import EMAIL, PASSWORD, MakeApp

_TABLE = "tivu_auth_api_tokens"


async def _ada(app: AsyncTestApp) -> tuple[AuthService, Identity]:
    identity = await app.container.get(DatabaseUserProvider).find_by_credentials(
        {"email": EMAIL, "password": PASSWORD}
    )
    assert identity is not None
    return app.container.get(AuthService), identity


async def _status(app: AsyncTestApp, token: str) -> int:
    response = await app.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    return response.status_code


async def test_one_token_is_revoked_and_the_others_go_on(
    make_app: MakeApp, clock: FrozenClock
) -> None:
    async with make_app() as app:
        auth, ada = await _ada(app)
        credentials = {"email": EMAIL, "password": PASSWORD, "name": "laptop"}
        laptop = (await app.post("/api/auth/token", json=credentials)).json()["access_token"]
        clock.advance(timedelta(seconds=1))  # listed by the time they were made
        phone = await auth.issue_api_token(ada, name="phone")
        assert await _status(app, laptop) == 200
        assert await _status(app, phone) == 200

        listed = await auth.list_api_tokens(ada.id)
        assert [token.name for token in listed] == ["laptop", "phone"]
        # Another user cannot revoke it.
        assert not await auth.revoke_api_token("someone-else", listed[0].id)
        assert await auth.revoke_api_token(ada.id, listed[0].id)
        assert not await auth.revoke_api_token(ada.id, listed[0].id)

        assert await _status(app, laptop) == 401
        assert await auth.verify_api_token(laptop) is None
        assert await _status(app, phone) == 200
        assert [token.name for token in await auth.list_api_tokens(ada.id)] == ["phone"]


async def test_all_tokens_of_a_user_are_revoked(make_app: MakeApp) -> None:
    async with make_app() as app:
        auth, ada = await _ada(app)
        tokens = [await auth.issue_api_token(ada) for _ in range(2)]

        assert await auth.revoke_api_tokens(ada.id) == 2

        assert [await _status(app, token) for token in tokens] == [401, 401]
        assert await auth.list_api_tokens(ada.id) == []


async def test_the_database_holds_a_hash_and_never_the_token(make_app: MakeApp) -> None:
    async with make_app() as app:
        auth, ada = await _ada(app)
        token = await auth.issue_api_token(ada, name="ci")
        rows = await app.container.get(Database).table(_TABLE).get()
        assert len(rows) == 1
        assert rows[0]["token_hash"] == sha256(token.encode()).hexdigest()
        assert token not in [str(value) for value in rows[0].values()]


async def test_last_used_is_not_written_on_every_request(
    make_app: MakeApp, clock: FrozenClock
) -> None:
    async with make_app() as app:
        auth, ada = await _ada(app)
        token = await auth.issue_api_token(ada)
        created = clock.now()

        async def last_used() -> object:
            (row,) = await auth.list_api_tokens(ada.id)
            assert row.created_at == created
            return row.last_used_at

        assert await last_used() is None
        assert await _status(app, token) == 200
        assert await last_used() == created
        clock.advance(timedelta(seconds=59))
        assert await _status(app, token) == 200
        assert await last_used() == created
        clock.advance(timedelta(minutes=5))
        assert await _status(app, token) == 200
        assert await last_used() == clock.now()


async def test_an_expired_token_is_refused_and_removed_later(
    make_app: MakeApp, clock: FrozenClock
) -> None:
    async with make_app() as app:
        auth, ada = await _ada(app)
        short = await auth.issue_api_token(ada, name="short", ttl=timedelta(hours=1))
        (listed,) = await auth.list_api_tokens(ada.id)
        assert listed.expires_at == clock.now() + timedelta(hours=1)

        clock.advance(timedelta(hours=1))
        assert await _status(app, short) == 401
        assert await auth.list_api_tokens(ada.id) == []

        await auth.issue_api_token(ada, name="next")
        rows = await app.container.get(Database).table(_TABLE).get()
        assert [row["name"] for row in rows] == ["next"]


async def test_a_token_of_an_earlier_version_is_refused(
    make_app: MakeApp, clock: FrozenClock
) -> None:
    async with make_app() as app:
        _auth, ada = await _ada(app)
        claims = {
            "sub": ada.id,
            "exp": int(clock.now().timestamp()) + 60,
            "typ": "api",
            "stamp": getattr(ada, "auth_stamp", None),
        }
        old = app.container.get(Encrypter).encrypt_json(claims)
        assert await _status(app, old) == 401


async def test_a_dead_token_is_not_listed(make_app: MakeApp) -> None:
    async with make_app() as app:
        auth, ada = await _ada(app)
        await auth.issue_api_token(ada)
        await app.container.get(DatabaseUserProvider).update_password(ada.id, "new-password")
        assert await auth.list_api_tokens(ada.id) == []


async def test_a_name_that_is_too_long_is_refused(make_app: MakeApp) -> None:
    async with make_app() as app:
        auth, ada = await _ada(app)
        with pytest.raises(ValueError, match="name"):
            await auth.issue_api_token(ada, name="x" * 256)
        credentials = {"email": EMAIL, "password": PASSWORD, "name": "x" * 256}
        assert (await app.post("/api/auth/token", json=credentials)).status_code == 422
