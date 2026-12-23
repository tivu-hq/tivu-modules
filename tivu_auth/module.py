"""AuthModule wiring AuthConfig, AuthService, AuthMiddleware, and API auth routes."""

from __future__ import annotations

from importlib.metadata import version
from typing import Annotated

from fastapi import Request
from pydantic import BaseModel, Field
from tivu.core import Clock, Container, Module, ModuleMeta, ServiceCollection, SystemClock
from tivu.db import MIGRATIONS, Database
from tivu.hosting import (
    STAGED_MIDDLEWARE,
    CurrentContext,
    Inject,
    MiddlewareEntry,
    MiddlewareStage,
    Router,
)
from tivu.jobs import JOBS
from tivu.mail import Mailer
from tivu.rate import MemoryRateLimitBackend, RateLimiter
from tivu.security import Encrypter, Identity, UrlSigner, UserProvider
from tivu.sessions import current_session
from tivu.support import HttpError

from tivu_auth.accounts import (
    SEND_JOB,
    AccountFlows,
    AccountRoutes,
    check_provider,
    register_account_routes,
    required_mailer,
)
from tivu_auth.limits import AuthLimits
from tivu_auth.middleware import AuthMiddleware
from tivu_auth.migrations import auth_migrations
from tivu_auth.service import AuthConfig, AuthService
from tivu_auth.tokens import NAME_MAX_LENGTH


class _CredentialsPayload(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=4096)


class _TokenPayload(_CredentialsPayload):
    # PostgreSQL stores no NUL.
    name: str = Field("", max_length=NAME_MAX_LENGTH, pattern=r"^[^\x00]*$")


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

    def __init__(
        self, *, config: AuthConfig | None = None, routes: AccountRoutes | None = None
    ) -> None:
        self._config = config if config is not None else AuthConfig()
        self._routes = routes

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
        # The app's limiter, such as one with Redis, else one in the memory of this
        # process. Resolved late, so the order of the modules does not matter.
        services.add_factory(
            AuthLimits,
            lambda r: AuthLimits(
                r.get_optional(RateLimiter)
                or RateLimiter(MemoryRateLimitBackend(clock=r.get_optional(Clock))),
                r.get(AuthConfig),
            ),
        )
        if self._routes is not None:
            self._configure_account_routes(services, self._routes)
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

    def _configure_account_routes(self, services: ServiceCollection, routes: AccountRoutes) -> None:
        services.contribute(JOBS, SEND_JOB)
        services.add_factory(
            AccountFlows,
            lambda r: AccountFlows(
                routes,
                r.get(AuthService),
                required_mailer(r.get_optional(Mailer)),
                r.get(Encrypter),
                r.get_optional(Clock) or SystemClock(),
            ),
        )

    async def on_startup(self, container: Container) -> None:
        if self._routes is not None:
            check_provider(container.get_optional(UserProvider))

    def register_api_routes(self, router: Router) -> None:
        auth_router = router.group("/auth").tags("auth").name("auth.")

        async def login(
            payload: _CredentialsPayload,
            request: Request,
            auth: Annotated[AuthService, Inject(AuthService)],
            limits: Annotated[AuthLimits, Inject(AuthLimits)],
        ) -> dict[str, object]:
            await limits.login(request, payload.email)
            identity = await auth.login(current_session(), payload.email, payload.password)
            await limits.logged_in(request, payload.email)
            return _serialize_identity(identity)

        async def logout(
            auth: Annotated[AuthService, Inject(AuthService)],
        ) -> dict[str, str]:
            auth.logout(current_session())
            return {"status": "ok"}

        async def issue_token(
            payload: _TokenPayload,
            request: Request,
            auth: Annotated[AuthService, Inject(AuthService)],
            limits: Annotated[AuthLimits, Inject(AuthLimits)],
        ) -> dict[str, str]:
            await limits.login(request, payload.email)
            identity = await auth.authenticate(payload.email, payload.password)
            await limits.logged_in(request, payload.email)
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
        if self._routes is not None:
            register_account_routes(auth_router, self._routes)
