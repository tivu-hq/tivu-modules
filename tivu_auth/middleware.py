"""Pure-ASGI authentication middleware binding resolved identities onto RequestContext."""

from __future__ import annotations

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send
from tivu.core import (
    TivuError,
    current_container,
    current_context,
    current_scope,
    has_context,
    use_context,
)
from tivu.security import Identity, UserProvider
from tivu.sessions import Session

from tivu_auth.service import AuthConfig, AuthService, stamp_is_current


def _extract_bearer_token(headers: Headers) -> str | None:
    raw = headers.get("authorization")
    if not raw:
        return None
    scheme, _, token = raw.partition(" ")
    if scheme.lower() != "bearer":
        return None
    stripped = token.strip()
    return stripped if stripped else None


class AuthMiddleware:
    """Pure-ASGI middleware authenticating bearer tokens or active sessions.

    Checks ``Authorization: Bearer <token>`` first; when no bearer header is
    present, falls back to the active :class:`~tivu.sessions.Session`. When an
    authenticated :class:`~tivu.security.Identity` is resolved, binds
    ``user_id``, ``auth_kind``, and ``attributes["identity"]`` onto the current
    :class:`~tivu.core.RequestContext`.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        auth_service: AuthService | None = None,
        user_provider: UserProvider | None = None,
        config: AuthConfig | None = None,
    ) -> None:
        self.app = app
        self._auth_service = auth_service
        self._user_provider = user_provider
        self._config = config

    def _resolve_deps(self) -> tuple[AuthService | None, UserProvider | None, AuthConfig]:
        auth_service = self._auth_service
        user_provider = self._user_provider
        config = self._config

        if (auth_service is None or user_provider is None or config is None) and has_context():
            try:
                container = current_container()
            except TivuError:
                container = None
            if container is not None:
                if auth_service is None:
                    auth_service = container.get_optional(AuthService)
                if user_provider is None:
                    user_provider = container.get_optional(UserProvider)
                if config is None:
                    config = container.get_optional(AuthConfig)

        if user_provider is None and auth_service is not None:
            user_provider = auth_service.user_provider
        if config is None and auth_service is not None:
            config = auth_service.config

        return auth_service, user_provider, config or AuthConfig()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        auth_service, user_provider, config = self._resolve_deps()
        identity: Identity | None = None
        auth_kind: str | None = None

        bearer_token = _extract_bearer_token(Headers(scope=scope))
        if bearer_token is not None:
            if auth_service is not None:
                candidate = await auth_service.verify_api_token(bearer_token)
                if candidate is not None and candidate.is_authenticated:
                    identity = candidate
                    auth_kind = "bearer"
        elif has_context() and user_provider is not None:
            try:
                req_scope = current_scope()
            except TivuError:
                req_scope = None
            if req_scope is not None:
                found, session = req_scope.get_scoped(Session)
                if found and isinstance(session, Session):
                    raw_user_id = session.get(config.session_user_key)
                    if isinstance(raw_user_id, str) and raw_user_id:
                        candidate = await user_provider.find_by_id(raw_user_id)
                        if (
                            candidate is not None
                            and candidate.is_authenticated
                            and stamp_is_current(candidate, session.get(config.session_stamp_key))
                        ):
                            identity = candidate
                            auth_kind = "session"

        if identity is not None and auth_kind is not None:
            ctx = (
                current_context()
                .evolve(user_id=identity.id, auth_kind=auth_kind)
                .with_attributes(identity=identity)
            )
            with use_context(ctx):
                await self.app(scope, receive, send)
            return

        await self.app(scope, receive, send)
