"""Authentication configuration and service for sessions, bearer tokens, and signed links."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from hmac import compare_digest
from typing import Protocol, runtime_checkable
from urllib.parse import parse_qsl, urlsplit

from tivu.core import Clock, SystemClock, TivuError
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
_STAMP_CLAIM = "stamp"
_PURPOSE_PARAM = "purpose"
_PURPOSE_EMAIL_VERIFICATION = "email-verification"
_EXPIRES_PARAM = "expires"
_EMAIL_PARAM = "email"
_TOKEN_TYPE_EMAIL = "email"


@dataclass(frozen=True, slots=True)
class AuthConfig:
    """Configuration for :class:`AuthService` and :class:`AuthMiddleware`."""

    session_user_key: str = "_auth_user_id"
    session_stamp_key: str = "_auth_stamp"
    token_ttl: timedelta = timedelta(hours=24)
    verification_ttl: timedelta = timedelta(hours=24)
    password_reset_ttl: timedelta = timedelta(hours=1)


def auth_stamp(identity: Identity) -> str | None:
    """Return the stamp of ``identity``, or None when its provider gives none.

    A stamp is an optional ``auth_stamp`` attribute of the identity: a text that
    changes when the password of the user changes. It must not be a secret.
    """
    stamp = getattr(identity, "auth_stamp", None)
    # Reading another type as "no stamp" would switch the check off without a word.
    if stamp is not None and not isinstance(stamp, str):
        raise TypeError("auth_stamp must be a str or None")
    return stamp or None


def stamp_is_current(identity: Identity, saved: object) -> bool:
    """True if ``saved``, from a session or a token, is still the stamp of ``identity``."""
    current = auth_stamp(identity)
    if current is None or not isinstance(saved, str):
        return current is None and saved is None
    return compare_digest(saved.encode(), current.encode())


def _invalid_reset_token() -> HttpError:
    return HttpError(400, "Bad Request", detail="Invalid or expired password reset token")


def _invalid_verification_link() -> HttpError:
    return HttpError(400, "Bad Request", detail="Invalid or expired verification link")


@runtime_checkable
class PasswordReplacer(Protocol):
    """A :class:`~tivu.security.UserProvider` that can reset a password in one safe step."""

    async def replace_password(self, user_id: str, new_password: str, *, auth_stamp: str) -> bool:
        """Change the password only if the user is active and still has ``auth_stamp``.

        The check and the write must be one step, such as one ``UPDATE`` whose
        ``WHERE`` holds the old password hash. Return False if nothing changed.
        """
        ...


@runtime_checkable
class EmailVerifier(Protocol):
    """A :class:`~tivu.security.UserProvider` that can record a verified email address."""

    async def mark_email_verified(self, user_id: str, *, email: str) -> bool:
        """Record it only if ``email`` is still the address of the user.

        The check and the write must be one step, such as one ``UPDATE``. Return
        False if nothing changed.
        """
        ...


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
        """Authenticate credentials and sign the user in to ``session``."""
        identity = await self.authenticate(email, password)
        self.sign_in(session, identity)
        return identity

    def sign_in(self, session: Session, identity: Identity) -> None:
        """Rotate the session ID and bind ``identity`` and its stamp to ``session``.

        It does not check a password. After users change their own password, read
        their identity again from the provider and pass it here: their session
        then goes on, and all their other sessions end.
        """
        stamp = auth_stamp(identity)
        session.regenerate()
        session.set(self._config.session_user_key, identity.id)
        if stamp is None:
            session.pop(self._config.session_stamp_key)
        else:
            session.set(self._config.session_stamp_key, stamp)

    def logout(self, session: Session) -> None:
        """Invalidate the current session and clear all stored session data."""
        session.invalidate()

    def issue_api_token(
        self,
        identity: Identity,
        *,
        ttl: timedelta | None = None,
    ) -> str:
        """Issue an encrypted bearer token bound to ``identity`` and its stamp."""
        effective_ttl = ttl if ttl is not None else self._config.token_ttl
        exp = int((self._clock.now() + effective_ttl).timestamp())
        claims: dict[str, object] = {"sub": identity.id, "exp": exp, "typ": _TOKEN_TYPE_API}
        stamp = auth_stamp(identity)
        if stamp is not None:
            claims[_STAMP_CLAIM] = stamp
        return self._encrypter.encrypt_json(claims)

    async def verify_api_token(self, token: str) -> Identity | None:
        """Verify an encrypted API bearer token and resolve its :class:`Identity`."""
        decoded = self._decode_typed_token(token, expected_type=_TOKEN_TYPE_API)
        if decoded is None:
            return None
        sub, stamp = decoded
        identity = await self._user_provider.find_by_id(sub)
        if identity is None or not identity.is_authenticated:
            return None
        return identity if stamp_is_current(identity, stamp) else None

    def create_email_verification_url(
        self,
        user_id: str,
        email: str,
        *,
        base_path: str = "/api/auth/verify-email",
    ) -> str:
        """Create a temporary signed URL that verifies ``email`` for ``user_id``.

        The address is encrypted in it, because URLs end up in logs.
        """
        return self._url_signer.temporary_signed_url(
            base_path,
            expires_in=self._config.verification_ttl,
            params={
                _USER_ID_PARAM: user_id,
                _PURPOSE_PARAM: _PURPOSE_EMAIL_VERIFICATION,
                _EMAIL_PARAM: self._encrypter.encrypt_json(
                    {"typ": _TOKEN_TYPE_EMAIL, "email": email}
                ),
            },
        )

    async def verify_email(self, url: str) -> str:
        """Record the email address of a verification URL and return the ``user_id``.

        ``url`` is the ``base_path`` that was signed plus the query of the request.
        The signature covers the text, so the absolute URL of a request does not
        match a relative ``base_path``.

        Raise HTTP 400 for a URL that is not valid, and when the user has another
        address by now. A URL works again until it expires, for the same address,
        so a mail scanner that opens it does not use it up. The provider must be an
        :class:`EmailVerifier`.
        """
        provider = self._user_provider
        if not isinstance(provider, EmailVerifier):
            raise TivuError("verify_email needs a UserProvider with mark_email_verified()")
        user_id, email = self._read_verification_url(url)
        if not await provider.mark_email_verified(user_id, email=email):
            raise _invalid_verification_link()
        return user_id

    def _read_verification_url(self, url: str) -> tuple[str, str]:
        try:
            self._url_signer.assert_valid_signature(url)
        except InvalidSignatureError as exc:
            raise _invalid_verification_link() from exc

        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)

        def only(name: str) -> str:
            values = [value for key, value in pairs if key == name]
            if len(values) != 1 or not values[0]:
                raise _invalid_verification_link()
            return values[0]

        only(_EXPIRES_PARAM)
        if only(_PURPOSE_PARAM) != _PURPOSE_EMAIL_VERIFICATION:
            raise _invalid_verification_link()
        try:
            payload = self._encrypter.decrypt_json(only(_EMAIL_PARAM))
        except InvalidPayloadError as exc:
            raise _invalid_verification_link() from exc
        email = payload.get("email") if isinstance(payload, dict) else None
        if not isinstance(email, str) or payload.get("typ") != _TOKEN_TYPE_EMAIL:
            raise _invalid_verification_link()
        return only(_USER_ID_PARAM), email

    async def create_password_reset_token(self, user_id: str) -> str | None:
        """Create a reset token that works until the password of ``user_id`` changes.

        Return None when there is no active user with this id: send no mail then.
        """
        identity = await self._user_provider.find_by_id(user_id)
        if identity is None or not identity.is_authenticated:
            return None
        stamp = auth_stamp(identity)
        if stamp is None:
            raise TivuError(
                "password reset needs a UserProvider whose identities have an auth_stamp; "
                "without it a used reset token would work again"
            )
        exp = int((self._clock.now() + self._config.password_reset_ttl).timestamp())
        return self._encrypter.encrypt_json(
            {"sub": user_id, "exp": exp, "typ": _TOKEN_TYPE_RESET, _STAMP_CLAIM: stamp}
        )

    async def verify_password_reset_token(self, token: str) -> str:
        """Verify a password reset token and return its ``user_id`` or raise HTTP 400.

        This only reads: two requests can both pass. Use :meth:`reset_password` to
        change the password.
        """
        user_id, _stamp = await self._check_reset_token(token)
        return user_id

    async def reset_password(self, token: str, new_password: str) -> str:
        """Use a reset token once: change the password and return the ``user_id``.

        Raise HTTP 400 for a token that is not valid or no longer valid. The
        provider must be a :class:`PasswordReplacer`. Check the rules for new
        passwords before the call.
        """
        provider = self._user_provider
        if not isinstance(provider, PasswordReplacer):
            raise TivuError("reset_password needs a UserProvider with replace_password()")
        user_id, stamp = await self._check_reset_token(token)
        if not await provider.replace_password(user_id, new_password, auth_stamp=stamp):
            raise _invalid_reset_token()
        return user_id

    async def _check_reset_token(self, token: str) -> tuple[str, str]:
        decoded = self._decode_typed_token(token, expected_type=_TOKEN_TYPE_RESET)
        if decoded is None:
            raise _invalid_reset_token()
        sub, stamp = decoded
        if not isinstance(stamp, str):
            raise _invalid_reset_token()
        identity = await self._user_provider.find_by_id(sub)
        if (
            identity is None
            or not identity.is_authenticated
            or not stamp_is_current(identity, stamp)
        ):
            raise _invalid_reset_token()
        return sub, stamp

    def _decode_typed_token(self, token: str, *, expected_type: str) -> tuple[str, object] | None:
        """Return the user id and the stamp of a token of this type that has not expired."""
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
        return sub, payload.get(_STAMP_CLAIM)
