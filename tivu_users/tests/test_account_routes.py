"""The opt-in routes of ``tivu-auth``: sign-up, password reset and email verification."""

from __future__ import annotations

from datetime import timedelta
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from tivu.core import FrozenClock, TivuError
from tivu.jobs import JobsModule, QueueDriver, Worker
from tivu.mail import MailMessage, MailModule, MemoryMailTransport
from tivu.security import KeyRing
from tivu.testing import AsyncTestApp

from tivu_auth import AccountRoutes, AuthModule, AuthService, MailKind, default_mail
from tivu_users import DatabaseUserProvider
from tivu_users.tests.conftest import EMAIL, PASSWORD, MakeApp

BASE = "https://app.example.com"
NEW = "a-new-password"
_ANSWER = {"status": "accepted"}


def _auth(compose_mail: Any = default_mail) -> AuthModule:
    routes = AccountRoutes(base_url=BASE, signup=True, compose_mail=compose_mail)
    return AuthModule(routes=routes)


def _mail() -> tuple[MailModule, MemoryMailTransport]:
    box = MemoryMailTransport()
    return MailModule(transport=box), box


def _link(message: MailMessage, path: str) -> str:
    """Return the token or the query of the link to ``path`` in a mail."""
    assert message.text is not None
    link = next(word for word in message.text.split() if word.startswith("http"))
    parts = urlsplit(link)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == BASE + path
    if path == "/verify-email":
        return parts.query
    return parse_qs(parts.query)["token"][0]


async def _login(app: AsyncTestApp, email: str, password: str) -> int:
    credentials = {"email": email, "password": password}
    return (await app.post("/api/auth/login", json=credentials)).status_code


async def _post(app: AsyncTestApp, path: str, **body: str) -> tuple[int, Any]:
    response = await app.post(f"/api/auth{path}", json=body)
    return response.status_code, response.json()


async def test_sign_up_creates_the_account_when_the_link_is_confirmed(make_app: MakeApp) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        assert await _post(app, "/signup", email="bob@example.com") == (202, _ANSWER)
        (message,) = box.sent
        assert message.to == ("bob@example.com",)
        token = _link(message, "/confirm-signup")
        users = app.container.get(DatabaseUserProvider)
        assert await users.find_by_email("bob@example.com") is None

        for password in ("short", "x" * 129):
            status, problem = await _post(
                app, "/signup/confirm", token=token, name="Bob", password=password
            )
            assert status == 422
            assert problem["title"] == HTTPStatus(422).phrase

        done = await _post(app, "/signup/confirm", token=token, name="Bob", password=NEW)
        assert done == (201, {"status": "ok"})
        user = await users.find_by_email("bob@example.com")
        assert user is not None
        assert (user.name, user.email_verified_at is not None) == ("Bob", True)
        assert await _login(app, "bob@example.com", NEW) == 200

        status, _ = await _post(app, "/signup/confirm", token=token, name="Eve", password=NEW)
        assert status == 400


async def test_sign_up_answers_the_same_for_an_address_with_an_account(make_app: MakeApp) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        assert await _post(app, "/signup", email=EMAIL.upper()) == (202, _ANSWER)
        (message,) = box.sent
        assert message.to == (EMAIL,)  # the stored address, not the typed one
        token = _link(message, "/reset-password")
        status, _ = await _post(app, "/password-reset/confirm", token=token, password=NEW)
        assert status == 200
        assert await _login(app, EMAIL, NEW) == 200


@pytest.mark.parametrize("path", ["/signup/confirm", "/password-reset/confirm"])
async def test_a_token_of_something_else_is_refused(make_app: MakeApp, path: str) -> None:
    mail, _box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        users = app.container.get(DatabaseUserProvider)
        ada = await users.find_by_email(EMAIL)
        assert ada is not None
        api_token = await app.container.get(AuthService).issue_api_token(ada.to_identity())
        for token in ("nonsense", api_token):
            status, _ = await _post(app, path, token=token, name="Eve", password=NEW)
            assert status == 400


async def test_a_sign_up_link_expires(make_app: MakeApp, clock: FrozenClock) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        await _post(app, "/signup", email="bob@example.com")
        token = _link(box.sent[0], "/confirm-signup")
        clock.advance(timedelta(hours=24))
        status, _ = await _post(app, "/signup/confirm", token=token, name="Bob", password=NEW)
        assert status == 400


async def test_a_reset_link_works_once(make_app: MakeApp) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        assert await _login(app, EMAIL, PASSWORD) == 200
        forged = {"Host": "evil.example", "X-Forwarded-Host": "evil.example"}
        response = await app.post("/api/auth/password-reset", json={"email": EMAIL}, headers=forged)
        assert (response.status_code, response.json()) == (202, _ANSWER)
        token = _link(box.sent[0], "/reset-password")  # the configured base URL

        status, _ = await _post(app, "/password-reset/confirm", token=token, password="short")
        assert status == 422
        done = await _post(app, "/password-reset/confirm", token=token, password=NEW)
        assert done == (200, {"status": "ok"})
        assert (await app.get("/api/auth/me")).status_code == 401
        assert await _login(app, EMAIL, PASSWORD) == 401
        assert await _login(app, EMAIL, NEW) == 200
        status, _ = await _post(app, "/password-reset/confirm", token=token, password=NEW)
        assert status == 400


async def test_a_reset_link_expires(make_app: MakeApp, clock: FrozenClock) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        await _post(app, "/password-reset", email=EMAIL)
        token = _link(box.sent[0], "/reset-password")
        clock.advance(timedelta(hours=1))
        status, _ = await _post(app, "/password-reset/confirm", token=token, password=NEW)
        assert status == 400


@pytest.mark.parametrize("path", ["/password-reset", "/verify-email/send"])
async def test_no_mail_and_the_same_answer_without_an_active_account(
    make_app: MakeApp, path: str
) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        assert await _post(app, path, email="nobody@example.com") == (202, _ANSWER)
        users = app.container.get(DatabaseUserProvider)
        ada = await users.find_by_email(EMAIL)
        assert ada is not None
        await users.update_user(ada.id, is_active=False)
        assert await _post(app, path, email=EMAIL) == (202, _ANSWER)
        assert box.sent == ()


async def test_an_email_address_is_verified(make_app: MakeApp) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        assert await _post(app, "/verify-email/send", email=EMAIL) == (202, _ANSWER)
        query = _link(box.sent[0], "/verify-email")

        status, _ = await _post(app, "/verify-email", query=query.replace("user_id=", "user_id=x"))
        assert status == 400
        # What a page has in location.search
        assert await _post(app, "/verify-email", query=f"?{query}") == (200, {"status": "ok"})
        user = await app.container.get(DatabaseUserProvider).find_by_email(EMAIL)
        assert user is not None and user.email_verified_at is not None


async def test_mail_goes_through_the_queue_when_there_is_one(make_app: MakeApp) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[JobsModule(), mail]) as app:
        queue = app.container.get(QueueDriver)
        worker = app.container.get(Worker)
        for email in (EMAIL, "nobody@example.com"):
            assert await _post(app, "/password-reset", email=email) == (202, _ANSWER)
        assert box.sent == ()
        # The same work for both addresses, and no secret in the queue.
        jobs = [await queue.pop("default"), await queue.pop("default")]
        assert [job.payload for job in jobs if job] == [
            {"kind": "reset", "email": EMAIL},
            {"kind": "reset", "email": "nobody@example.com"},
        ]
        for job in jobs:
            assert job is not None
            await queue.release(job, delay=timedelta())
        await worker.run(stop_when_empty=True)
        (message,) = box.sent
        _link(message, "/reset-password")


async def test_a_mail_that_fails_does_not_change_the_answer(make_app: MakeApp) -> None:
    class _Down:
        async def send(self, message: MailMessage) -> None:
            raise ConnectionError("mail server is down")

    async with make_app(auth=_auth(), modules=[MailModule(transport=_Down())]) as app:
        assert await _post(app, "/password-reset", email=EMAIL) == (202, _ANSWER)


async def test_the_app_can_replace_the_texts(make_app: MakeApp) -> None:
    def compose_mail(kind: MailKind, to: str, link: str) -> MailMessage:
        if kind != "reset":
            return default_mail(kind, to, link)
        return MailMessage(to=(to,), subject="Passwort", text=f"Hier: {link}")

    mail, box = _mail()
    async with make_app(auth=_auth(compose_mail=compose_mail), modules=[mail]) as app:
        await _post(app, "/password-reset", email=EMAIL)
        assert box.sent[0].subject == "Passwort"
        _link(box.sent[0], "/reset-password")


@pytest.mark.parametrize("content_type", ["text/plain", "application/x-www-form-urlencoded"])
async def test_a_form_of_another_site_is_not_read(make_app: MakeApp, content_type: str) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        response = await app.post(
            "/api/auth/password-reset",
            content=f'{{"email": "{EMAIL}"}}',
            headers={"Content-Type": content_type},
        )
        assert response.status_code == 422
        assert box.sent == ()


@pytest.mark.parametrize(
    "email",
    [
        "no-at-sign",
        "a@b.cc,d@e.ff",
        "a@b.cc\r\nBcc: x@y.zz",
        # What a mail header reads as victim@example.com, each one with a count of its own.
        "(x)victim@example.com",
        "victim(x)@example.com",
        "victim@example.com(x)",
        "victim@(x)example.com",
        "=?utf-8?q?victim?=@example.com",
        "v:victim@example.com",
        "victim\\@example.com",
        "victim@[192.0.2.1]",
        "victim@192.0.2.1",
        "victim@example.com.",
        "victim@-example.com",
        "victim@localhost",
        ".victim@example.com",
        "vic..tim@example.com",
        "v" * 65 + "@example.com",
        "jos\u00e9@example.com",
        "ada@b\u00fccher.example",
        "\u212aim@example.com",  # the Kelvin sign, which lower() turns into k
    ],
)
async def test_an_address_that_is_not_one_is_refused(make_app: MakeApp, email: str) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        status, _ = await _post(app, "/signup", email=email)
        assert status == 422
        assert box.sent == ()


@pytest.mark.parametrize(
    "email",
    [
        "bob+news@example.com",
        "o'brien@mail.sub.example.co.uk",
        "first.last@example.technology",
        "a_b-c{d}~e=f@xn--bcher-kva.example",
    ],
)
async def test_a_common_address_is_accepted(make_app: MakeApp, email: str) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        assert await _post(app, "/signup", email=email) == (202, _ANSWER)
        assert box.sent[0].to == (email,)


async def test_one_form_of_an_address_is_used_everywhere(make_app: MakeApp) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        assert await _post(app, "/signup", email="  Bob@Example.COM ") == (202, _ANSWER)
        assert box.sent[0].to == ("bob@example.com",)
        token = _link(box.sent[0], "/confirm-signup")
        await _post(app, "/signup/confirm", token=token, name="Bob", password=NEW)
        user = await app.container.get(DatabaseUserProvider).find_by_email("bob@example.com")
        assert user is not None and user.email == "bob@example.com"


@pytest.mark.parametrize("name", ["a\x00b", "Bob\r\nBcc: x@y.zz"])
async def test_a_name_with_control_characters_is_refused(make_app: MakeApp, name: str) -> None:
    mail, box = _mail()
    async with make_app(auth=_auth(), modules=[mail]) as app:
        await _post(app, "/signup", email="bob@example.com")
        token = _link(box.sent[0], "/confirm-signup")
        status, _ = await _post(app, "/signup/confirm", token=token, name=name, password=NEW)
        assert status == 422


async def test_nothing_is_added_without_the_setting(make_app: MakeApp) -> None:
    async with make_app() as app:
        for path in ("/signup", "/password-reset", "/verify-email/send", "/verify-email"):
            assert (await app.post(f"/api/auth{path}", json={})).status_code == 404


async def test_sign_up_is_off_unless_asked_for(make_app: MakeApp) -> None:
    mail, _box = _mail()
    auth = AuthModule(routes=AccountRoutes(base_url=BASE))
    async with make_app(auth=auth, modules=[mail]) as app:
        for path in ("/signup", "/signup/confirm"):
            assert (await app.post(f"/api/auth{path}", json={})).status_code == 404
        assert await _post(app, "/password-reset", email=EMAIL) == (202, _ANSWER)


async def test_the_routes_need_a_mailer(make_app: MakeApp) -> None:
    with pytest.raises(TivuError, match="MailModule"):
        async with make_app(auth=_auth()):
            pass


@pytest.mark.parametrize(
    "options",
    [
        {"base_url": "app.example.com"},
        {"base_url": "javascript:alert(1)"},
        {"base_url": "https://app.example.com?x=1"},
        {"base_url": BASE, "reset_path": "//evil.example/reset"},
        {"base_url": BASE, "verify_path": "verify"},
        {"base_url": BASE, "signup_path": "/s?next=/x"},
    ],
)
def test_links_that_could_lead_elsewhere_are_refused(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        AccountRoutes(**options)


def test_the_readme_example(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    readme = (Path(__file__).parents[2] / "README.md").read_text(encoding="utf-8")
    code = readme.split("## Account routes")[1].split("```python\n")[1].split("```")[0]
    database = f"sqlite+aiosqlite:///{tmp_path / 'app.db'}"
    for written, used in {
        "sqlite+aiosqlite:///app.db": database,
        'SmtpMailTransport(hostname="smtp.example.com")': "box",
    }.items():
        assert written in code
        code = code.replace(written, used)
    monkeypatch.chdir(tmp_path)  # the example reads .env
    monkeypatch.setenv("APP_KEY", KeyRing.generate())
    box = MemoryMailTransport()
    exec(code, {"box": box, "__name__": "__main__"})  # `python main.py` makes the tables
    namespace: dict[str, Any] = {"box": box, "__name__": "main"}
    exec(code, namespace)  # what the server imports

    app = namespace["app"]
    with TestClient(app, base_url="https://testserver") as client:
        email = {"email": "bob@example.com"}
        assert client.post("/api/auth/signup", json=email).status_code == 202
        token = _link(box.sent[0], "/confirm-signup")
        account = {"token": token, "name": "Bob", "password": NEW}
        assert client.post("/api/auth/signup/confirm", json=account).status_code == 201
        assert client.post("/api/auth/login", json={**email, "password": NEW}).status_code == 200
        assert client.get("/api/auth/me").status_code == 200
