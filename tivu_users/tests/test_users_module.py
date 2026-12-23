"""Tests for the official ``tivu-users`` workspace module."""

from __future__ import annotations

import importlib.metadata
import inspect
import runpy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from tivu.core import (
    Clock,
    Container,
    Env,
    FrozenClock,
    Module,
    ModuleMeta,
    compose,
)
from tivu.db import Database, DatabaseConfig, DatabaseModule, Migrator
from tivu.hosting import AppOptions, create_app
from tivu.security import (
    Argon2Hasher,
    Gate,
    Identity,
    KeyRing,
    PasswordHasher,
    SecurityModule,
    UserProvider,
)
from tivu.support import HttpError
from tivu.testing import AsyncTestApp, TestApp

from tivu_users import (
    DatabaseUserProvider,
    User,
    UserIdentity,
    UsersModule,
    users_migrations,
)


def _fast_hasher() -> Argon2Hasher:
    return Argon2Hasher(time_cost=1, memory_cost=8192, parallelism=1)


def _test_env() -> Env:
    return Env.from_mapping({"APP_KEY": KeyRing.generate()})


async def _boot_app(
    *,
    clock: FrozenClock | None = None,
) -> tuple[AsyncTestApp, DatabaseUserProvider, FrozenClock]:
    effective_clock = clock or FrozenClock(datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC))
    app = AsyncTestApp(
        compose(
            DatabaseModule(config=DatabaseConfig(url="sqlite+aiosqlite:///:memory:")),
            SecurityModule(),
            UsersModule(),
        ),
        options=AppOptions(env=_test_env()),
        overrides={
            Clock: effective_clock,
            PasswordHasher: _fast_hasher(),
        },
    )
    await app.__aenter__()
    migrator = app.container.get(Migrator)
    await migrator.migrate()
    provider = app.container.get(DatabaseUserProvider)
    return app, provider, effective_clock


async def test_migrations_and_provider_binding() -> None:
    app, provider, _clock = await _boot_app()
    try:
        migrator = app.container.get(Migrator)
        status = await migrator.status()
        expected_ids = [m.id for m in users_migrations()]
        assert [entry["id"] for entry in status] == expected_ids
        assert all(entry["applied"] for entry in status)

        bound_provider = app.container.get(UserProvider)
        assert bound_provider is provider
        assert isinstance(bound_provider, UserProvider)
    finally:
        await app.__aexit__(None, None, None)


async def test_create_user_normalizes_email_and_rejects_duplicate_409() -> None:
    app, provider, clock = await _boot_app()
    try:
        user = await provider.create_user(
            email="  Alice@Example.COM ",
            name="Alice",
            password="s3cret-password",
            roles=("admin", "editor"),
            permissions=("users.manage",),
        )
        assert isinstance(user, User)
        assert user.email == "alice@example.com"
        assert user.name == "Alice"
        assert user.password_hash != "s3cret-password"
        assert user.roles == frozenset({"admin", "editor"})
        assert user.permissions == frozenset({"users.manage"})
        assert user.is_active is True
        assert user.email_verified_at is None
        assert user.created_at == clock.now()

        public = user.to_public_dict()
        assert "password_hash" not in public
        assert public["email"] == "alice@example.com"
        assert public["roles"] == ["admin", "editor"]
        assert public["permissions"] == ["users.manage"]

        fetched = await provider.get_user(user.id)
        assert fetched == user

        by_email = await provider.find_by_email("ALICE@example.com")
        assert by_email == user

        identity = await provider.find_by_id(user.id)
        assert isinstance(identity, UserIdentity)
        assert isinstance(identity, Identity)
        assert identity.id == user.id
        assert identity.email == "alice@example.com"
        assert identity.name == "Alice"
        assert identity.is_authenticated is True
        assert identity.has_role("admin")
        assert identity.has_permission("users.manage")

        with pytest.raises(HttpError) as exc_info:
            await provider.create_user(
                email="ALICE@example.com",
                name="Alice Clone",
                password="another-password",
            )
        assert exc_info.value.status_code == 409
        assert exc_info.value.detail == "Email already registered"
    finally:
        await app.__aexit__(None, None, None)


async def test_find_by_credentials_valid_wrong_password_and_inactive() -> None:
    app, provider, _clock = await _boot_app()
    try:
        user = await provider.create_user(
            email="bob@example.com",
            name="Bob",
            password="correct-horse-battery",
            roles=("member",),
        )

        # Valid credentials (case-insensitive email)
        identity = await provider.find_by_credentials(
            {"email": "  BOB@Example.com ", "password": "correct-horse-battery"}
        )
        assert isinstance(identity, UserIdentity)
        assert identity.id == user.id
        assert identity.roles == frozenset({"member"})

        # Wrong password
        assert (
            await provider.find_by_credentials(
                {"email": "bob@example.com", "password": "wrong-password"}
            )
            is None
        )

        # Unknown email / missing fields
        assert (
            await provider.find_by_credentials(
                {"email": "nobody@example.com", "password": "correct-horse-battery"}
            )
            is None
        )
        assert await provider.find_by_credentials({"email": "bob@example.com"}) is None
        assert await provider.find_by_credentials({}) is None

        # Inactive user
        updated = await provider.update_user(user.id, is_active=False)
        assert updated is not None
        assert updated.is_active is False
        assert (
            await provider.find_by_credentials(
                {"email": "bob@example.com", "password": "correct-horse-battery"}
            )
            is None
        )
    finally:
        await app.__aexit__(None, None, None)


async def test_update_user_verify_email_update_password_and_delete() -> None:
    app, provider, clock = await _boot_app()
    try:
        user = await provider.create_user(
            email="carol@example.com",
            name="Carol",
            password="old-password",
            roles=("viewer",),
            permissions=("posts.read",),
        )

        # Update user fields
        updated = await provider.update_user(
            user.id,
            name="Carol Updated",
            roles=("admin",),
            permissions=("users.manage", "posts.read"),
            is_active=True,
        )
        assert updated is not None
        assert updated.name == "Carol Updated"
        assert updated.roles == frozenset({"admin"})
        assert updated.permissions == frozenset({"users.manage", "posts.read"})
        assert await provider.update_user("missing-id", name="Nobody") is None

        # Mark email verified
        clock.advance(timedelta(minutes=5))
        assert await provider.mark_email_verified(user.id) is True
        assert await provider.mark_email_verified("missing-id") is False
        verified = await provider.get_user(user.id)
        assert verified is not None
        assert verified.email_verified_at == clock.now()

        # Only for the address the user has now
        clock.advance(timedelta(minutes=5))
        assert await provider.mark_email_verified(user.id, email="old@example.com") is False
        unchanged = await provider.get_user(user.id)
        assert unchanged is not None
        assert unchanged.email_verified_at == verified.email_verified_at
        assert await provider.mark_email_verified(user.id, email=" Carol@Example.com") is True

        # Update password
        assert await provider.update_password(user.id, "new-password") is True
        assert await provider.update_password("missing-id", "new-password") is False
        assert (
            await provider.find_by_credentials(
                {"email": "carol@example.com", "password": "old-password"}
            )
            is None
        )
        authed = await provider.find_by_credentials(
            {"email": "carol@example.com", "password": "new-password"}
        )
        assert authed is not None
        assert authed.id == user.id

        # List and delete
        listed = await provider.list_users()
        assert [u.id for u in listed] == [user.id]

        assert await provider.delete_user(user.id) is True
        assert await provider.delete_user(user.id) is False
        assert await provider.get_user(user.id) is None
        assert await provider.find_by_id(user.id) is None
    finally:
        await app.__aexit__(None, None, None)


def test_http_api_users_authorization_via_test_app(tmp_path: Path) -> None:
    db_file = tmp_path / "users_http.db"
    created_ids: list[str] = []

    class _SeedModule(Module):
        meta = ModuleMeta(name="seed_users", depends_on=("tivu_users",))

        async def on_startup(self, container: Container) -> None:
            gate = container.get(Gate)
            gate.define(
                "users.manage",
                lambda identity: "users.manage" in identity.permissions,
            )
            await container.get(Migrator).migrate()
            provider = container.get(DatabaseUserProvider)
            alice = await provider.create_user(
                email="alice@example.com",
                name="Alice",
                password="secret-password",
                roles=("admin",),
                permissions=("users.manage",),
            )
            created_ids.append(alice.id)

    composition = compose(
        DatabaseModule(config=DatabaseConfig(url=f"sqlite+aiosqlite:///{db_file}")),
        SecurityModule(),
        UsersModule(),
        _SeedModule(),
    )

    with TestApp(
        composition,
        options=AppOptions(env=_test_env()),
        overrides={PasswordHasher: _fast_hasher()},
    ) as client:
        alice_id = created_ids[0]

        # Unauthenticated request is rejected with 403
        unauth = client.get("/api/users")
        assert unauth.status_code == 403

        # Authenticated user without users.manage permission is rejected with 403
        regular_identity = UserIdentity(
            id="u-regular",
            email="regular@example.com",
            name="Regular",
            roles=frozenset({"member"}),
            permissions=frozenset(),
        )
        with client.acting_as("u-regular", attributes={"identity": regular_identity}):
            assert client.get("/api/users").status_code == 403
            assert client.get(f"/api/users/{alice_id}").status_code == 403
            assert client.delete(f"/api/users/{alice_id}").status_code == 403

        # Authenticated admin with users.manage can list, show, and delete users
        admin_identity = UserIdentity(
            id=alice_id,
            email="alice@example.com",
            name="Alice",
            roles=frozenset({"admin"}),
            permissions=frozenset({"users.manage"}),
        )
        with client.acting_as(alice_id, attributes={"identity": admin_identity}):
            list_resp = client.get("/api/users")
            assert list_resp.status_code == 200
            list_body = list_resp.json()
            assert len(list_body["users"]) == 1
            assert list_body["users"][0]["id"] == alice_id
            assert list_body["users"][0]["email"] == "alice@example.com"
            assert "password_hash" not in list_body["users"][0]

            show_resp = client.get(f"/api/users/{alice_id}")
            assert show_resp.status_code == 200
            show_body = show_resp.json()
            assert show_body["id"] == alice_id
            assert show_body["name"] == "Alice"
            assert "password_hash" not in show_body

            missing_resp = client.get("/api/users/does-not-exist")
            assert missing_resp.status_code == 404

            del_resp = client.delete(f"/api/users/{alice_id}")
            assert del_resp.status_code == 204

            del_again = client.delete(f"/api/users/{alice_id}")
            assert del_again.status_code == 404

            empty_list = client.get("/api/users")
            assert empty_list.status_code == 200
            assert empty_list.json() == {"users": []}


def test_users_module_boots_with_create_app() -> None:
    app = create_app(
        compose(
            DatabaseModule(config=DatabaseConfig(url="sqlite+aiosqlite:///:memory:")),
            SecurityModule(),
            UsersModule(),
        ),
        options=AppOptions(env=_test_env()),
    )
    assert isinstance(app.container.get(DatabaseUserProvider), DatabaseUserProvider)
    assert app.container.get(UserProvider) is app.container.get(DatabaseUserProvider)


async def test_user_repr_omits_password_hash() -> None:
    app, provider, _clock = await _boot_app()
    try:
        user = await provider.create_user(
            email="repr@example.com",
            name="Repr User",
            password="top-secret-password",
        )
        rendered = repr(user)
        assert "password_hash" not in rendered
        assert user.password_hash not in rendered
    finally:
        await app.__aexit__(None, None, None)


async def test_find_by_id_returns_none_for_deactivated_user() -> None:
    app, provider, _clock = await _boot_app()
    try:
        user = await provider.create_user(
            email="deactivated@example.com",
            name="Deactivated",
            password="password-123",
        )
        assert await provider.find_by_id(user.id) is not None

        updated = await provider.update_user(user.id, is_active=False)
        assert updated is not None
        assert updated.is_active is False

        assert await provider.find_by_id(user.id) is None
        fetched = await provider.get_user(user.id)
        assert fetched is not None
        assert fetched.is_active is False
    finally:
        await app.__aexit__(None, None, None)


async def test_find_by_credentials_invokes_verify_for_unknown_and_inactive_users() -> None:
    class _SpyHasher:
        def __init__(self, inner: Argon2Hasher) -> None:
            self._inner = inner
            self.hash_calls = 0
            self.verify_calls = 0

        async def hash(self, password: str) -> str:
            self.hash_calls += 1
            return await self._inner.hash(password)

        async def verify(self, password: str, encoded: str) -> bool:
            self.verify_calls += 1
            return await self._inner.verify(password, encoded)

        def needs_rehash(self, encoded: str) -> bool:
            return self._inner.needs_rehash(encoded)

    spy = _SpyHasher(_fast_hasher())
    clock = FrozenClock(datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC))
    app = AsyncTestApp(
        compose(
            DatabaseModule(config=DatabaseConfig(url="sqlite+aiosqlite:///:memory:")),
            SecurityModule(),
            UsersModule(),
        ),
        options=AppOptions(env=_test_env()),
        overrides={
            Clock: clock,
            PasswordHasher: spy,
        },
    )
    await app.__aenter__()
    try:
        await app.container.get(Migrator).migrate()
        provider = app.container.get(DatabaseUserProvider)

        user = await provider.create_user(
            email="inactive@example.com",
            name="Inactive",
            password="secret-password",
        )
        await provider.update_user(user.id, is_active=False)

        hash_calls_before = spy.hash_calls
        verify_calls_before = spy.verify_calls

        # Unknown user still invokes verify (and caches dummy hash once)
        assert (
            await provider.find_by_credentials(
                {"email": "missing@example.com", "password": "secret-password"}
            )
            is None
        )
        assert spy.hash_calls == hash_calls_before + 1
        assert spy.verify_calls == verify_calls_before + 1

        # Inactive user reuses cached dummy hash and still invokes verify
        assert (
            await provider.find_by_credentials(
                {"email": "inactive@example.com", "password": "secret-password"}
            )
            is None
        )
        assert spy.hash_calls == hash_calls_before + 1
        assert spy.verify_calls == verify_calls_before + 2
    finally:
        await app.__aexit__(None, None, None)


def test_the_module_has_the_version_of_its_package(monkeypatch: pytest.MonkeyPatch) -> None:
    # Run the module file again with another installed version: a number written in
    # the code would pass a comparison with today's pyproject.toml.
    monkeypatch.setattr(importlib.metadata, "version", {"tivu-users": "9.8.7"}.__getitem__)
    module = runpy.run_path(inspect.getfile(UsersModule))
    assert module["UsersModule"].meta.version == "9.8.7"


async def test_rows_written_by_the_first_release_are_read_and_sorted() -> None:
    """0.0.1 let sqlite3 write the datetimes: ISO text with an offset."""
    app, provider, clock = await _boot_app()
    try:
        old = await provider.create_user(email="old@example.com", name="Old", password="pw")
        written = clock.now()
        text = written.isoformat(" ")
        await (
            app.container.get(Database)
            .table("tivu_users")
            .update({"created_at": text, "email_verified_at": text})
        )
        clock.advance(timedelta(seconds=1))
        new = await provider.create_user(email="new@example.com", name="New", password="pw")

        users = await provider.list_users()
        assert [user.id for user in users] == [old.id, new.id]
        assert [user.created_at for user in users] == [written, clock.now()]
        assert users[0].email_verified_at == written
    finally:
        await app.__aexit__(None, None, None)
