"""Authentication configuration and service for sessions, bearer tokens, and signed links."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import parse_qsl, urlsplit

from tivu.core import Clock, SystemClock
from tivu.security import (
    Encrypter,
    Identity,
    InvalidPayloadError,
    InvalidSignatureError,
    UrlSigner,
    UserProvider,
)
from tivu.sessions import Session
from tivu.support import HttpError

_TOKEN_TYPE_API = "api"
_TOKEN_TYPE_RESET = "reset"
_USER_ID_PARAM = "user_id"
_PURPOSE_PARAM = "purpose"
_PURPOSE_EMAIL_VERIFICATION = "email-verification"
_EXPIRES_PARAM = "expires"


@dataclass(frozen=True, slots=True)
class AuthConfig:
    """Configuration for :class:`AuthService` and :class:`AuthMiddleware`."""

    session_user_key: str = "_auth_user_id"
    token_ttl: timedelta = timedelta(hours=24)
    verification_ttl: timedelta = timedelta(hours=24)
    password_reset_ttl: timedelta = timedelta(hours=1)


class AuthService:
    """Handles credential authentication, sessions, API tokens, verification, and resets."""

    __slots__ = ("_clock", "_config", "_encrypter", "_url_signer", "_user_provider")

    def __init__(
        self,
        user_provider: UserProvider,
        encrypter: Encrypter,
        url_signer: UrlSigner,
        clock: Clock | None = None,
        config: AuthConfig | None = None,
    ) -> None:
        self._user_provider = user_provider
        self._encrypter = encrypter
        self._url_signer = url_signer
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._config = config if config is not None else AuthConfig()

    @property
    def config(self) -> AuthConfig:
        """Return the active :class:`AuthConfig`."""
        return self._config

    @property
    def user_provider(self) -> UserProvider:
        """Return the configured :class:`~tivu.security.UserProvider`."""
        return self._user_provider

    async def authenticate(self, email: str, password: str) -> Identity:
        """Verify ``email`` and ``password`` via the provider or raise HTTP 401."""
        identity = await self._user_provider.find_by_credentials(
            {"email": email, "password": password}
        )
        if identity is None or not identity.is_authenticated:
            raise HttpError(401, "Unauthorized", detail="Invalid credentials")
        return identity

    async def login(self, session: Session, email: str, password: str) -> Identity:
        """Authenticate credentials, rotate the session ID, and bind the user ID."""
        identity = await self.authenticate(email, password)
        session.regenerate()
        session.set(self._config.session_user_key, identity.id)
        return identity

    def logout(self, session: Session) -> None:
        """Invalidate the current session and clear all stored session data."""
        session.invalidate()

    def issue_api_token(
        self,
        identity: Identity,
        *,
        ttl: timedelta | None = None,
    ) -> str:
        """Issue an encrypted bearer token bound to ``identity.id``."""
        effective_ttl = ttl if ttl is not None else self._config.token_ttl
        exp = int((self._clock.now() + effective_ttl).timestamp())
        return self._encrypter.encrypt_json(
            {"sub": identity.id, "exp": exp, "typ": _TOKEN_TYPE_API}
        )

    async def verify_api_token(self, token: str) -> Identity | None:
        """Verify an encrypted API bearer token and resolve its :class:`Identity`."""
        sub = self._decode_typed_token(token, expected_type=_TOKEN_TYPE_API)
        if sub is None:
            return None
        identity = await self._user_provider.find_by_id(sub)
        if identity is None or not identity.is_authenticated:
            return None
        return identity

    def create_email_verification_url(
        self,
        user_id: str,
        *,
        base_path: str = "/api/auth/verify-email",
    ) -> str:
        """Create a temporary signed URL for verifying ``user_id``'s email address."""
        return self._url_signer.temporary_signed_url(
            base_path,
            expires_in=self._config.verification_ttl,
            params={
                _USER_ID_PARAM: user_id,
                _PURPOSE_PARAM: _PURPOSE_EMAIL_VERIFICATION,
            },
        )

    def verify_email_url(self, url: str) -> str:
        """Verify a signed email verification URL and return its ``user_id``."""
        try:
            self._url_signer.assert_valid_signature(url)
        except InvalidSignatureError as exc:
            raise HttpError(
                400,
                "Bad Request",
                detail="Invalid or expired verification link",
            ) from exc

        parsed = urlsplit(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        purposes = [value for key, value in pairs if key == _PURPOSE_PARAM]
        expires = [value for key, value in pairs if key == _EXPIRES_PARAM]
        user_ids = [value for key, value in pairs if key == _USER_ID_PARAM]
        if (
            len(purposes) != 1
            or purposes[0] != _PURPOSE_EMAIL_VERIFICATION
            or len(expires) != 1
            or not expires[0]
            or len(user_ids) != 1
            or not user_ids[0]
        ):
            raise HttpError(
                400,
                "Bad Request",
                detail="Invalid or expired verification link",
            )
        return user_ids[0]

    def create_password_reset_token(self, user_id: str) -> str:
        """Create a short-lived encrypted password reset token for ``user_id``."""
        exp = int((self._clock.now() + self._config.password_reset_ttl).timestamp())
        return self._encrypter.encrypt_json({"sub": user_id, "exp": exp, "typ": _TOKEN_TYPE_RESET})

    def verify_password_reset_token(self, token: str) -> str:
        """Verify a password reset token and return its ``user_id`` or raise HTTP 400."""
        sub = self._decode_typed_token(token, expected_type=_TOKEN_TYPE_RESET)
        if sub is None:
            raise HttpError(
                400,
                "Bad Request",
                detail="Invalid or expired password reset token",
            )
        return sub

    def _decode_typed_token(self, token: str, *, expected_type: str) -> str | None:
        try:
            payload = self._encrypter.decrypt_json(token)
        except InvalidPayloadError:
            return None
        if not isinstance(payload, dict):
            return None
        if payload.get("typ") != expected_type:
            return None
        sub = payload.get("sub")
        exp = payload.get("exp")
        if not isinstance(sub, str) or not sub:
            return None
        if isinstance(exp, bool) or not isinstance(exp, int):
            return None
        if exp <= self._clock.now().timestamp():
            return None
        return sub
