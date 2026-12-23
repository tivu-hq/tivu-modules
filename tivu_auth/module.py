"""AuthModule wiring AuthConfig, AuthService, AuthMiddleware, and API auth routes."""

from __future__ import annotations

from importlib.metadata import version
from typing import Annotated

from pydantic import BaseModel, Field
from tivu.core import Clock, Module, ModuleMeta, ServiceCollection
from tivu.db import MIGRATIONS, Database
from tivu.hosting import (
    STAGED_MIDDLEWARE,
    CurrentContext,
    Inject,
    MiddlewareEntry,
    MiddlewareStage,
    Router,
)
from tivu.security import Encrypter, Identity, UrlSigner, UserProvider
from tivu.sessions import current_session
from tivu.support import HttpError

from tivu_auth.middleware import AuthMiddleware
from tivu_auth.migrations import auth_migrations
from tivu_auth.service import AuthConfig, AuthService
from tivu_auth.tokens import NAME_MAX_LENGTH


class _CredentialsPayload(BaseModel):
    email: str
    password: str


class _TokenPayload(_CredentialsPayload):
    name: str = Field("", max_length=NAME_MAX_LENGTH)


def _serialize_identity(identity: Identity) -> dict[str, object]:
    return {
        "id": identity.id,
        "roles": sorted(identity.roles),
        "permissions": sorted(identity.permissions),
    }


class AuthModule(Module):
    """Official tivu authentication module (sessions, bearer tokens, signed links)."""

    meta = ModuleMeta(
        name="tivu_auth",
        version=version("tivu-auth"),
        depends_on=("tivu_security", "tivu_sessions"),
    )

    def __init__(self, *, config: AuthConfig | None = None) -> None:
        self._config = config if config is not None else AuthConfig()

    def configure_services(self, services: ServiceCollection) -> None:
        services.add_instance(AuthConfig, self._config)
        for migration in auth_migrations():
            services.contribute(MIGRATIONS, migration)
        services.add_factory(
            AuthService,
            lambda r: AuthService(
                r.get(UserProvider),
                r.get(Encrypter),
                r.get(UrlSigner),
                clock=r.get_optional(Clock),
                config=r.get(AuthConfig),
                database=r.get_optional(Database),
            ),
        )
        services.contribute(
            STAGED_MIDDLEWARE,
            MiddlewareEntry(
                AuthMiddleware,
                {},
                stage=MiddlewareStage.AUTH,
                priority=0,
                owner=self.name,
            ),
        )

    def register_api_routes(self, router: Router) -> None:
        auth_router = router.group("/auth").tags("auth").name("auth.")

        async def login(
            payload: _CredentialsPayload,
            auth: Annotated[AuthService, Inject(AuthService)],
        ) -> dict[str, object]:
            identity = await auth.login(current_session(), payload.email, payload.password)
            return _serialize_identity(identity)

        async def logout(
            auth: Annotated[AuthService, Inject(AuthService)],
        ) -> dict[str, str]:
            auth.logout(current_session())
            return {"status": "ok"}

        async def issue_token(
            payload: _TokenPayload,
            auth: Annotated[AuthService, Inject(AuthService)],
        ) -> dict[str, str]:
            identity = await auth.authenticate(payload.email, payload.password)
            token = await auth.issue_api_token(identity, name=payload.name)
            return {"access_token": token, "token_type": "bearer"}

        async def me(ctx: CurrentContext) -> dict[str, object]:
            identity = ctx.attributes.get("identity")
            if not isinstance(identity, Identity) or not identity.is_authenticated:
                raise HttpError(401, "Unauthorized", detail="Authentication required")
            return _serialize_identity(identity)

        auth_router.post("/login", login, name="login")
        auth_router.post("/logout", logout, name="logout")
        auth_router.post("/token", issue_token, name="token")
        auth_router.get("/me", me, name="me")
