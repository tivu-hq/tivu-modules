"""The opt-in routes for sign-up, password reset and email verification."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from email.utils import parseaddr
from http import HTTPStatus
from typing import Annotated, Literal, Protocol, runtime_checkable
from urllib.parse import urlencode, urlsplit

from fastapi import BackgroundTasks, Request
from pydantic import AfterValidator, BaseModel, Field
from tivu.core import Clock, TivuError, current_container
from tivu.hosting import Inject, Router
from tivu.jobs import JobDefinition, Queue
from tivu.mail import Mailer, MailMessage
from tivu.security import Encrypter, InvalidPayloadError, UserProvider
from tivu.support import HttpError

from tivu_auth.limits import AuthLimits
from tivu_auth.service import AuthConfig, AuthService, EmailVerifier, PasswordReplacer

SEND_JOB_ID = "tivu_auth:account_mail"
_TOKEN_TYPE_SIGNUP = "signup"
_log = logging.getLogger("tivu_auth")

type MailKind = Literal["signup", "account_exists", "reset", "verify"]
type _Request = Literal["signup", "reset", "verify"]

_TEXTS: dict[MailKind, tuple[str, str]] = {
    "signup": ("Finish your sign-up", "Open this link to create your account"),
    "account_exists": (
        "You already have an account",
        "Someone asked to sign up with your address, which has an account. "
        "If you forgot your password, set a new one here",
    ),
    "reset": ("Reset your password", "Open this link to set a new password"),
    "verify": ("Verify your email address", "Open this link to verify your email address"),
}


def default_mail(kind: MailKind, to: str, link: str) -> MailMessage:
    """Return the mail that is sent when the app gives no text of its own."""
    subject, text = _TEXTS[kind]
    body = f"{text}:\n\n{link}\n\nIf you did not ask for this, ignore this mail.\n"
    return MailMessage(to=(to,), subject=subject, text=body)


@dataclass(frozen=True, slots=True)
class AccountRoutes:
    """Switches the account routes on: ``AuthModule(routes=AccountRoutes(base_url=...))``.

    The links in the mails lead to pages of your app: ``base_url`` plus one of the
    paths. They never come from the request. Sign-up is off unless ``signup`` is True.
    """

    base_url: str
    reset_path: str = "/reset-password"
    verify_path: str = "/verify-email"
    signup_path: str = "/confirm-signup"
    signup: bool = False
    compose_mail: Callable[[MailKind, str, str], MailMessage] = default_mail

    def __post_init__(self) -> None:
        url = urlsplit(self.base_url)
        if url.scheme not in ("http", "https") or not url.netloc or url.query or url.fragment:
            raise ValueError("base_url must be like https://app.example.com")
        object.__setattr__(self, "base_url", self.base_url.rstrip("/"))
        for path in (self.reset_path, self.verify_path, self.signup_path):
            if not path.startswith("/") or path.startswith("//") or set(path) & set("?#\\"):
                raise ValueError(f"a link path starts with one / and has no query: {path!r}")


@runtime_checkable
class AccountProvider(Protocol):
    """A :class:`~tivu.security.UserProvider` that the account routes can use."""

    async def find_account(self, email: str) -> tuple[str, str] | None:
        """Return the id and the stored address of the active user with ``email``.

        ``email`` is in lower case. Mail goes to the stored address, never to the
        one that was typed.
        """
        ...

    async def register(self, *, email: str, name: str, password: str) -> str | None:
        """Create a user whose address is verified and return the id.

        Return None if the address is taken.
        """
        ...


class AccountFlows:
    """The work behind the account routes: the mails and the sign-up."""

    def __init__(
        self,
        routes: AccountRoutes,
        auth: AuthService,
        mailer: Mailer,
        encrypter: Encrypter,
        clock: Clock,
    ) -> None:
        self._routes = routes
        self._auth = auth
        self._mailer = mailer
        self._encrypter = encrypter
        self._clock = clock

    @property
    def provider(self) -> AccountProvider:
        provider = self._auth.user_provider
        if not isinstance(provider, AccountProvider):
            raise TivuError("the account routes need find_account() and register()")
        return provider

    async def send(self, kind: _Request, email: str) -> None:
        """Send the mail that ``kind`` asks for, if ``email`` should get one."""
        account = await self.provider.find_account(email)
        if account is None:
            if kind == "signup":
                await self._mail("signup", email, self._signup_link(email))
            return
        user_id, address = account
        if kind == "verify":
            path = self._auth.create_email_verification_url(
                user_id, address, base_path=self._routes.verify_path
            )
            await self._mail("verify", address, self._routes.base_url + path)
            return
        token = await self._auth.create_password_reset_token(user_id)
        if token is not None:
            link = self._link(self._routes.reset_path, token)
            await self._mail("account_exists" if kind == "signup" else "reset", address, link)

    async def confirm_signup(self, token: str, name: str, password: str) -> None:
        """Create the account of a sign-up link, or raise HTTP 400."""
        email = self._signup_email(token)
        if (
            email is None
            or await self.provider.register(email=email, name=name, password=password) is None
        ):
            raise HttpError(400, "Bad Request", detail="Invalid or expired sign-up link")

    async def _mail(self, kind: MailKind, to: str, link: str) -> None:
        await self._mailer.send(self._routes.compose_mail(kind, to, link))

    def _link(self, path: str, token: str) -> str:
        return f"{self._routes.base_url}{path}?{urlencode({'token': token})}"

    def _signup_link(self, email: str) -> str:
        ttl = self._auth.config.verification_ttl
        claims = {
            "typ": _TOKEN_TYPE_SIGNUP,
            "email": email,
            "exp": int((self._clock.now() + ttl).timestamp()),
        }
        return self._link(self._routes.signup_path, self._encrypter.encrypt_json(claims))

    def _signup_email(self, token: str) -> str | None:
        try:
            claims = self._encrypter.decrypt_json(token)
        except InvalidPayloadError:
            return None
        if not isinstance(claims, dict) or claims.get("typ") != _TOKEN_TYPE_SIGNUP:
            return None
        email, expires = claims.get("email"), claims.get("exp")
        if not isinstance(email, str) or not isinstance(expires, int):
            return None
        return email if self._clock.now().timestamp() < expires else None


async def _send_job(payload: dict[str, str]) -> None:
    flows = current_container().get(AccountFlows)
    kind = payload["kind"]
    assert kind in ("signup", "reset", "verify")
    await flows.send(kind, payload["email"])


SEND_JOB = JobDefinition(job_id=SEND_JOB_ID, payload_type=dict, handler=_send_job)


async def _send_after_response(flows: AccountFlows, kind: _Request, email: str) -> None:
    try:
        await flows.send(kind, email)
    except Exception:
        _log.exception("could not send the %s mail of an account", kind)


async def _send_later(kind: _Request, email: str, background: BackgroundTasks) -> None:
    """Look the address up and send, after the request: it takes the same time for all."""
    container = current_container()
    queue = container.get_optional(Queue)
    if queue is None:
        background.add_task(_send_after_response, container.get(AccountFlows), kind, email)
    else:
        await queue.dispatch(SEND_JOB_ID, {"kind": kind, "email": email})


# A plain dot-atom local part and a host name with a dot. Comments, quotes, lists and
# address literals are out: a mail program reads such a text as another address, which
# would have a count of its own. Only ASCII: lower() and mail servers do not agree on more.
_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_ADDRESS = re.compile(rf"(?=[^@]{{1,64}}@){_ATOM}(?:\.{_ATOM})*@(?:{_LABEL}\.)+(?![0-9]+$){_LABEL}")


def _normalize_address(value: str) -> str:
    """Return the one form of an address that is counted, stored and sent to."""
    address = value.strip()
    # "=?" starts an encoded word, which the writer of a mail header decodes.
    if _ADDRESS.fullmatch(address) is None or "=?" in address or parseaddr(address)[1] != address:
        raise ValueError("not an email address")
    return address.lower()


class _Email(BaseModel):
    email: Annotated[str, Field(max_length=254), AfterValidator(_normalize_address)]


class _Token(BaseModel):
    token: str = Field(max_length=4096)


class _NewPassword(_Token):
    password: str


class _SignUp(_NewPassword):
    # No control characters: PostgreSQL stores no NUL, and a mail header no line break.
    name: str = Field(min_length=1, max_length=255, pattern=r"^[^\x00-\x1f\x7f]+$")


class _Query(BaseModel):
    query: str = Field(max_length=4096)


def _check_password(password: str, config: AuthConfig) -> None:
    low, high = config.password_min_length, config.password_max_length
    if not low <= len(password) <= high:
        status = HTTPStatus.UNPROCESSABLE_ENTITY
        detail = f"A password has {low} to {high} characters."
        raise HttpError(status, status.phrase, detail=detail)


_Accepted = {"status": "accepted"}
_Ok = {"status": "ok"}
_Limits = Annotated[AuthLimits, Inject(AuthLimits)]
_Flows = Annotated[AccountFlows, Inject(AccountFlows)]
_Auth = Annotated[AuthService, Inject(AuthService)]


def required_mailer(mailer: Mailer | None) -> Mailer:
    if mailer is None:
        raise TivuError("the account routes send mail: compose tivu.mail.MailModule")
    return mailer


def check_provider(provider: UserProvider | None) -> None:
    """Stop the start of an app where the account routes could not work."""
    for protocol in (AccountProvider, PasswordReplacer, EmailVerifier):
        if not isinstance(provider, protocol):
            raise TivuError(f"the account routes need a UserProvider that is a {protocol.__name__}")


def register_account_routes(router: Router, routes: AccountRoutes) -> None:
    """Add the account routes to the ``/auth`` router.

    Each one reads a JSON body only, which a form on another site cannot send.
    """

    async def request_reset(
        payload: _Email, request: Request, background: BackgroundTasks, limits: _Limits
    ) -> dict[str, str]:
        await limits.mail("password-reset", request, payload.email)
        await _send_later("reset", payload.email, background)
        return _Accepted

    async def reset(
        payload: _NewPassword, request: Request, limits: _Limits, auth: _Auth
    ) -> dict[str, str]:
        await limits.request("password-reset-confirm", request)
        _check_password(payload.password, auth.config)
        await auth.reset_password(payload.token, payload.password)
        return _Ok

    async def send_verification(
        payload: _Email, request: Request, background: BackgroundTasks, limits: _Limits
    ) -> dict[str, str]:
        await limits.mail("verify-email-send", request, payload.email)
        await _send_later("verify", payload.email, background)
        return _Accepted

    async def verify(
        payload: _Query, request: Request, limits: _Limits, auth: _Auth
    ) -> dict[str, str]:
        await limits.request("verify-email", request)
        await auth.verify_email(f"{routes.verify_path}?{payload.query.removeprefix('?')}")
        return _Ok

    async def sign_up(
        payload: _Email, request: Request, background: BackgroundTasks, limits: _Limits
    ) -> dict[str, str]:
        await limits.mail("signup", request, payload.email)
        await _send_later("signup", payload.email, background)
        return _Accepted

    async def confirm_sign_up(
        payload: _SignUp, request: Request, limits: _Limits, auth: _Auth, flows: _Flows
    ) -> dict[str, str]:
        await limits.request("signup-confirm", request)
        _check_password(payload.password, auth.config)
        await flows.confirm_signup(payload.token, payload.name, payload.password)
        return _Ok

    router.post("/password-reset", request_reset, name="password_reset", status_code=202)
    router.post("/password-reset/confirm", reset, name="password_reset.confirm")
    router.post("/verify-email/send", send_verification, name="verify_email.send", status_code=202)
    router.post("/verify-email", verify, name="verify_email")
    if routes.signup:
        router.post("/signup", sign_up, name="signup", status_code=202)
        router.post("/signup/confirm", confirm_sign_up, name="signup.confirm", status_code=201)
