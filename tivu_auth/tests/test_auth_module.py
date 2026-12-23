"""Tests for the official tivu-auth module using a standalone UserProvider stub."""

from __future__ import annotations

import importlib.metadata
import inspect
import runpy
import textwrap
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi import Request
from tivu.core import (
    Clock,
    Container,
    Env,
    FrozenClock,
    Module,
    ModuleMeta,
    ServiceCollection,
    TivuError,
    compose,
    current_context,
)
from tivu.db import DatabaseConfig, DatabaseModule, Migrator
from tivu.hosting import AppOptions, Router
from tivu.security import (
    BasicIdentity,
    Encrypter,
    Identity,
    KeyRing,
    SecurityModule,
    UrlSigner,
    UserProvider,
)
from tivu.sessions import MemorySessionStore, Session, SessionConfig, SessionModule
from tivu.support import HttpError
from tivu.testing import TestApp

from tivu_auth import AuthConfig, AuthMiddleware, AuthModule, AuthService


class _StubUserProvider:
    """In-memory UserProvider proving zero dependency on tivu-users."""

    def __init__(self, users: dict[str, tuple[str, BasicIdentity]]) -> None:
        # Maps email -> (password, identity)
        self._by_email = users
        self._by_id = {identity.id: identity for _pw, identity in users.values()}

    async def find_by_id(self, user_id: str) -> Identity | None:
        return self._by_id.get(user_id)

    async def find_by_credentials(self, credentials: Mapping[str, Any]) -> Identity | None:
        email = credentials.get("email")
        password = credentials.get("password")
        if not isinstance(email, str) or not isinstance(password, str):
            return None
        record = self._by_email.get(email)
        if record is None or record[0] != password:
            return None
        return record[1]


class _StubUserProviderModule(Module):
    meta = ModuleMeta(name="stub_users", version="0.0.1")

    def __init__(self, provider: UserProvider) -> None:
        self._provider = provider

    def configure_services(self, services: ServiceCollection) -> None:
        services.add_instance(UserProvider, self._provider)


class _Migrate(Module):
    meta = ModuleMeta(name="migrate", version="0.0.1")

    async def on_startup(self, container: Container) -> None:
        await container.get(Migrator).migrate()


def _make_provider() -> _StubUserProvider:
    ada = BasicIdentity(
        id="user-ada",
        roles=frozenset({"admin", "editor"}),
        permissions=frozenset({"posts:write", "posts:read"}),
    )
    return _StubUserProvider({"ada@example.com": ("s3cr3t!", ada)})


@dataclass(frozen=True, slots=True)
class _StampedIdentity(BasicIdentity):
    auth_stamp: str | None = None


class _StampedProvider(_StubUserProvider):
    """A provider of an app's own that gives a stamp and nothing else."""

    def __init__(self, stamp: str | None = "stamp-1") -> None:
        ada = _StampedIdentity(id="user-ada", auth_stamp=stamp)
        super().__init__({"ada@example.com": ("s3cr3t!", ada)})

    def set_stamp(self, stamp: str | None) -> None:
        password, identity = self._by_email["ada@example.com"]
        identity = replace(identity, auth_stamp=stamp)
        self._by_email["ada@example.com"] = (password, identity)
        self._by_id[identity.id] = identity


def _make_test_app(
    *,
    clock: FrozenClock | None = None,
    auth_config: AuthConfig | None = None,
    api_routes: Any = None,
    provider: _StubUserProvider | None = None,
) -> tuple[TestApp, FrozenClock, MemorySessionStore]:
    effective_clock = clock or FrozenClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    store = MemorySessionStore(clock=effective_clock)
    session_config = SessionConfig(cookie_name="sid", secure=False, same_site="lax")
    env = Env({"APP_KEY": KeyRing.generate()})

    composition = compose(
        DatabaseModule(config=DatabaseConfig(url="sqlite+aiosqlite:///:memory:")),
        _Migrate(),
        SecurityModule(),
        SessionModule(config=session_config, store=store),
        _StubUserProviderModule(provider or _make_provider()),
        AuthModule(config=auth_config),
    )
    app = TestApp(
        composition,
        options=AppOptions(env=env, api_routes=api_routes),
        overrides={Clock: effective_clock},
    )
    return app, effective_clock, store


def test_login_rotates_session_id_me_and_logout() -> None:
    def extra_routes(r: Router) -> None:
        def touch_session(session: Session) -> dict[str, str]:
            session.set("pre_login", "yes")
            return {"sid": session.id}

        def inspect_ctx() -> dict[str, object]:
            ctx = current_context()
            return {"user_id": ctx.user_id, "auth_kind": ctx.auth_kind}

        r.post("/touch", touch_session)
        r.get("/ctx", inspect_ctx)

    test_app, _clock, _store = _make_test_app(api_routes=extra_routes)
    with test_app as client:
        # Unauthenticated /api/auth/me returns 401.
        r_unauth = client.get("/api/auth/me")
        assert r_unauth.status_code == 401

        # Establish a pre-login session cookie to verify fixation defense.
        r_touch = client.post("/api/touch")
        assert r_touch.status_code == 200
        pre_login_sid = r_touch.json()["sid"]

        # Login succeeds, rotates session ID, and authenticates subsequent requests.
        r_login = client.post(
            "/api/auth/login",
            json={"email": "ada@example.com", "password": "s3cr3t!"},
        )
        assert r_login.status_code == 200
        assert r_login.json() == {
            "id": "user-ada",
            "roles": ["admin", "editor"],
            "permissions": ["posts:read", "posts:write"],
        }
        set_cookie = r_login.headers.get("set-cookie", "")
        assert "sid=" in set_cookie
        assert f"sid={pre_login_sid};" not in set_cookie

        # Replaying the pre-login session ID must not be authenticated.
        r_fixated = client.get("/api/auth/me", headers={"Cookie": f"sid={pre_login_sid}"})
        assert r_fixated.status_code == 401

        # Active session authenticates /api/auth/me and binds RequestContext.
        r_me = client.get("/api/auth/me")
        assert r_me.status_code == 200
        assert r_me.json() == {
            "id": "user-ada",
            "roles": ["admin", "editor"],
            "permissions": ["posts:read", "posts:write"],
        }
        r_ctx = client.get("/api/ctx")
        assert r_ctx.json() == {"user_id": "user-ada", "auth_kind": "session"}

        # Logout invalidates the session; /api/auth/me returns 401 again.
        r_logout = client.post("/api/auth/logout")
        assert r_logout.status_code == 200
        assert client.get("/api/auth/me").status_code == 401


def test_invalid_credentials_return_401() -> None:
    test_app, _clock, _store = _make_test_app()
    with test_app as client:
        r_login = client.post(
            "/api/auth/login",
            json={"email": "ada@example.com", "password": "wrong"},
        )
        assert r_login.status_code == 401

        r_token = client.post(
            "/api/auth/token",
            json={"email": "nobody@example.com", "password": "s3cr3t!"},
        )
        assert r_token.status_code == 401


def test_bearer_token_issue_verify_and_expiry_with_frozen_clock() -> None:
    def extra_routes(r: Router) -> None:
        def inspect_ctx() -> dict[str, object]:
            ctx = current_context()
            return {"user_id": ctx.user_id, "auth_kind": ctx.auth_kind}

        r.get("/ctx", inspect_ctx)

    config = AuthConfig(token_ttl=timedelta(minutes=30))
    test_app, clock, _store = _make_test_app(auth_config=config, api_routes=extra_routes)
    with test_app as client:
        r_token = client.post(
            "/api/auth/token",
            json={"email": "ada@example.com", "password": "s3cr3t!"},
        )
        assert r_token.status_code == 200
        body = r_token.json()
        assert body["token_type"] == "bearer"
        token = body["access_token"]
        assert isinstance(token, str) and token

        headers = {"Authorization": f"Bearer {token}"}
        r_me = client.get("/api/auth/me", headers=headers)
        assert r_me.status_code == 200
        assert r_me.json()["id"] == "user-ada"

        r_ctx = client.get("/api/ctx", headers=headers)
        assert r_ctx.json() == {"user_id": "user-ada", "auth_kind": "bearer"}

        # Tampered token is rejected.
        r_bad = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}x"})
        assert r_bad.status_code == 401

        # Advance clock past token_ttl -> token expires.
        clock.advance(timedelta(minutes=31))
        r_expired = client.get("/api/auth/me", headers=headers)
        assert r_expired.status_code == 401


def test_the_module_has_the_version_of_its_package(monkeypatch: pytest.MonkeyPatch) -> None:
    # Run the module file again with another installed version: a number written in
    # the code would pass a comparison with today's pyproject.toml.
    monkeypatch.setattr(importlib.metadata, "version", {"tivu-auth": "9.8.7"}.__getitem__)
    module = runpy.run_path(inspect.getfile(AuthModule))
    assert module["AuthModule"].meta.version == "9.8.7"


class _VerifyingProvider(_StampedProvider):
    """A provider whose users can change their email."""

    def __init__(self) -> None:
        super().__init__()
        self.email = "ada@example.com"
        self.verified: list[str] = []

    async def mark_email_verified(self, user_id: str, *, email: str) -> bool:
        if user_id != "user-ada" or email != self.email:
            return False
        self.verified.append(email)
        return True


async def test_a_verification_link_counts_for_its_email_address_only() -> None:
    provider = _VerifyingProvider()
    test_app, _clock, _store = _make_test_app(provider=provider)
    with test_app:
        auth = test_app.container.get(AuthService)
        url = auth.create_email_verification_url("user-ada", "ada@example.com")
        assert "ada%40" not in url and "ada@" not in url  # links end up in logs
        assert await auth.verify_email(url) == "user-ada"

        provider.email = "new@example.com"
        with pytest.raises(HttpError) as changed:
            await auth.verify_email(url)
        assert changed.value.status_code == 400
        assert provider.verified == ["ada@example.com"]


async def test_the_readme_route_verifies_the_link_it_mails() -> None:
    readme = (Path(__file__).parents[2] / "README.md").read_text(encoding="utf-8")
    section = readme.split("### Verify an email address")[1]
    route = section.split("```python\n")[1].split("```")[0].split("# in the route")[1]
    body = textwrap.indent("# " + route.strip() + "\nreturn user_id", "    ")
    namespace: dict[str, Any] = {}
    exec(f"async def route(request, auth):\n{body}", namespace)

    test_app, _clock, _store = _make_test_app(provider=_VerifyingProvider())
    with test_app:
        auth = test_app.container.get(AuthService)
        path = auth.create_email_verification_url("user-ada", "ada@example.com")
        # What the app gets when the reader opens the mailed link
        request = Request(
            {
                "type": "http",
                "scheme": "https",
                "server": ("example.com", 443),
                "path": "/api/auth/verify-email",
                "query_string": urlsplit(path).query.encode(),
                "headers": [],
            }
        )
        assert await namespace["route"](request, auth) == "user-ada"


async def test_a_verification_link_does_not_take_the_email_of_another_token() -> None:
    test_app, _clock, _store = _make_test_app(provider=_VerifyingProvider())
    with test_app:
        auth = test_app.container.get(AuthService)
        signer = test_app.container.get(UrlSigner)
        encrypter = test_app.container.get(Encrypter)
        for value in ("ada@example.com", encrypter.encrypt_json({"sub": "user-ada"})):
            url = signer.temporary_signed_url(
                "/api/auth/verify-email",
                expires_in=timedelta(hours=1),
                params={"user_id": "user-ada", "purpose": "email-verification", "email": value},
            )
            with pytest.raises(HttpError) as refused:
                await auth.verify_email(url)
            assert refused.value.status_code == 400


async def test_verify_email_needs_a_provider_that_can_mark_it() -> None:
    test_app, _clock, _store = _make_test_app(provider=_StampedProvider())
    with test_app:
        auth = test_app.container.get(AuthService)
        url = auth.create_email_verification_url("user-ada", "ada@example.com")
        with pytest.raises(TivuError, match="mark_email_verified"):
            await auth.verify_email(url)


async def test_email_verification_url_and_password_reset_token() -> None:
    config = AuthConfig(
        verification_ttl=timedelta(hours=2),
        password_reset_ttl=timedelta(minutes=15),
    )
    test_app, clock, _store = _make_test_app(auth_config=config, provider=_VerifyingProvider())
    with test_app:
        auth = test_app.container.get(AuthService)

        # Email verification URL: valid before expiry, rejected when tampered or expired.
        verify_url = auth.create_email_verification_url("user-ada", "ada@example.com")
        assert "/api/auth/verify-email" in verify_url
        assert await auth.verify_email(verify_url) == "user-ada"

        tampered_url = verify_url.replace("user-ada", "user-eve")
        with pytest.raises(HttpError) as exc_tampered:
            await auth.verify_email(tampered_url)
        assert exc_tampered.value.status_code == 400

        # Password reset token: valid before expiry, rejected as API token.
        reset_token = await auth.create_password_reset_token("user-ada")
        assert reset_token is not None
        assert await auth.verify_password_reset_token(reset_token) == "user-ada"
        assert await auth.create_password_reset_token("user-eve") is None
        assert await auth.verify_api_token(reset_token) is None

        # API token cannot be used as a password reset token.
        ada = await auth.authenticate("ada@example.com", "s3cr3t!")
        api_token = await auth.issue_api_token(ada)
        with pytest.raises(HttpError) as exc_wrong_typ:
            await auth.verify_password_reset_token(api_token)
        assert exc_wrong_typ.value.status_code == 400

        # Advance past password_reset_ttl (15m): reset token expires, verify URL still valid.
        clock.advance(timedelta(minutes=16))
        with pytest.raises(HttpError) as exc_reset_exp:
            await auth.verify_password_reset_token(reset_token)
        assert exc_reset_exp.value.status_code == 400
        assert await auth.verify_email(verify_url) == "user-ada"

        # Advance past verification_ttl (2h total): verify URL expires.
        clock.advance(timedelta(hours=2))
        with pytest.raises(HttpError) as exc_verify_exp:
            await auth.verify_email(verify_url)
        assert exc_verify_exp.value.status_code == 400


def test_auth_middleware_is_pure_asgi() -> None:
    from starlette.middleware.base import BaseHTTPMiddleware

    assert not issubclass(AuthMiddleware, BaseHTTPMiddleware)


async def test_verify_email_rejects_generic_or_non_expiring_signed_urls() -> None:
    test_app, _clock, _store = _make_test_app(provider=_VerifyingProvider())
    with test_app:
        auth = test_app.container.get(AuthService)
        signer = test_app.container.get(UrlSigner)

        # Generic non-expiring signed URL with only user_id=1
        generic_signed = signer.sign_url("/api/auth/verify-email", params={"user_id": "1"})
        with pytest.raises(HttpError) as exc_generic:
            await auth.verify_email(generic_signed)
        assert exc_generic.value.status_code == 400

        # Non-expiring signed URL with email-verification purpose (missing expires)
        no_expiry = signer.sign_url(
            "/api/auth/verify-email",
            params={"user_id": "1", "purpose": "email-verification"},
        )
        with pytest.raises(HttpError) as exc_no_expiry:
            await auth.verify_email(no_expiry)
        assert exc_no_expiry.value.status_code == 400

        # Temporary signed URL missing purpose
        no_purpose = signer.temporary_signed_url(
            "/api/auth/verify-email",
            expires_in=timedelta(hours=1),
            params={"user_id": "1"},
        )
        with pytest.raises(HttpError) as exc_no_purpose:
            await auth.verify_email(no_purpose)
        assert exc_no_purpose.value.status_code == 400

        # Temporary signed URL with wrong purpose
        wrong_purpose = signer.temporary_signed_url(
            "/api/auth/verify-email",
            expires_in=timedelta(hours=1),
            params={"user_id": "1", "purpose": "other-action"},
        )
        with pytest.raises(HttpError) as exc_wrong_purpose:
            await auth.verify_email(wrong_purpose)
        assert exc_wrong_purpose.value.status_code == 400


def _sign_in(client: Any) -> dict[str, str]:
    """Log the client in by cookie and return the headers of a new API token."""
    credentials = {"email": "ada@example.com", "password": "s3cr3t!"}
    assert client.post("/api/auth/login", json=credentials).status_code == 200
    token = client.post("/api/auth/token", json=credentials).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("new_stamp", ["stamp-2", None])
def test_a_new_stamp_ends_sessions_and_api_tokens(new_stamp: str | None) -> None:
    provider = _StampedProvider()
    test_app, _clock, _store = _make_test_app(provider=provider)
    with test_app as client:
        headers = _sign_in(client)
        assert client.get("/api/auth/me").status_code == 200
        assert client.get("/api/auth/me", headers=headers).status_code == 200

        provider.set_stamp(new_stamp)

        assert client.get("/api/auth/me").status_code == 401
        assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_sessions_and_api_tokens_of_the_old_version_are_refused() -> None:
    def extra_routes(r: Router) -> None:
        def old_login(session: Session) -> dict[str, str]:
            session.set("_auth_user_id", "user-ada")
            return {}

        r.post("/old-login", old_login)

    test_app, clock, _store = _make_test_app(api_routes=extra_routes, provider=_StampedProvider())
    with test_app as client:
        assert client.post("/api/old-login").status_code == 200
        assert client.get("/api/auth/me").status_code == 401

        expires = int(clock.now().timestamp()) + 60
        old = test_app.container.get(Encrypter).encrypt_json(
            {"sub": "user-ada", "exp": expires, "typ": "api"}
        )
        headers = {"Authorization": f"Bearer {old}"}
        assert client.get("/api/auth/me", headers=headers).status_code == 401


@pytest.mark.parametrize("provider", [_make_provider(), _StampedProvider()])
async def test_old_reset_tokens_are_refused(provider: _StubUserProvider) -> None:
    test_app, clock, _store = _make_test_app(provider=provider)
    with test_app:
        auth = test_app.container.get(AuthService)
        expires = int(clock.now().timestamp()) + 60
        old = test_app.container.get(Encrypter).encrypt_json(
            {"sub": "user-ada", "exp": expires, "typ": "reset"}
        )
        with pytest.raises(HttpError):
            await auth.verify_password_reset_token(old)


@pytest.mark.parametrize("provider", [_make_provider(), _StampedProvider(stamp=None)])
async def test_without_a_stamp_no_reset_token_is_made(provider: _StubUserProvider) -> None:
    test_app, _clock, _store = _make_test_app(provider=provider)
    with test_app as client:
        headers = _sign_in(client)
        assert client.get("/api/auth/me").status_code == 200
        assert client.get("/api/auth/me", headers=headers).status_code == 200
        with pytest.raises(TivuError, match="auth_stamp"):
            await test_app.container.get(AuthService).create_password_reset_token("user-ada")


async def test_a_stamp_that_is_not_text_is_an_error() -> None:
    provider = _StampedProvider(stamp=3)  # ty: ignore[invalid-argument-type]
    test_app, _clock, _store = _make_test_app(provider=provider)
    with test_app:
        auth = test_app.container.get(AuthService)
        with pytest.raises(TypeError, match="auth_stamp"):
            await auth.create_password_reset_token("user-ada")


async def test_reset_password_needs_a_provider_that_can_replace_it() -> None:
    test_app, _clock, _store = _make_test_app(provider=_StampedProvider())
    with test_app:
        auth = test_app.container.get(AuthService)
        token = await auth.create_password_reset_token("user-ada")
        assert token is not None
        with pytest.raises(TivuError, match="replace_password"):
            await auth.reset_password(token, "new-password")
