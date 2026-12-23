# tivu-modules

Official feature modules for the [Tivu](https://github.com/tivu-hq/tivu) Python modular-monolith framework.

Each module is an independently versioned, flat single-folder Python wheel that integrates with Tivu via explicit composition (`compose(...)`) and core protocols (`tivu.security.UserProvider`, `MIGRATIONS`, `STAGED_MIDDLEWARE`).

## Included Modules

| Directory | PyPI Package | Import Name | Purpose |
|---|---|---|---|
| `tivu_users/` | `tivu-users` | `tivu_users` | Database-backed user CRUD, roles/permissions, migrations, and `DatabaseUserProvider` |
| `tivu_auth/` | `tivu-auth` | `tivu_auth` | Session & bearer token authentication, email verification links, password reset tokens, and `AuthMiddleware` |

## Zero-Cycle Design

`tivu-auth` never imports `tivu-users`. Both depend only on core `tivu` protocols (`tivu.security.UserProvider` and `tivu.security.Identity`), so apps can use `tivu-auth` with `tivu-users` OR with their own custom `User` model and `UserProvider`.

```python
from tivu.core import Env, compose
from tivu.db import DatabaseConfig, DatabaseModule
from tivu.hosting import AppOptions, create_app
from tivu.security import SecurityModule
from tivu.sessions import SessionModule
from tivu_auth import AuthModule
from tivu_users import UsersModule

app = create_app(
    compose(
        DatabaseModule(config=DatabaseConfig(url="sqlite+aiosqlite:///app.db")),
        SecurityModule(),
        SessionModule(),
        UsersModule(),
        AuthModule(),
    ),
    options=AppOptions(env=Env.from_environ()),  # APP_KEY: `tivu key:generate`
)
```

The routes under `/api/users` need the ability `users.manage`, which your app defines, else they
answer 403 to everyone: `gate.define("users.manage", lambda identity: "users.manage" in
identity.permissions)` on the `tivu.security.Gate` of the container.

## Account routes

`AuthModule` always has `/api/auth/login`, `logout`, `token` and `me`. Sign-up, password reset
and email verification are added only when you ask for them:

```python
import asyncio

from tivu.core import Env, compose
from tivu.db import DatabaseConfig, DatabaseModule, Migrator
from tivu.hosting import AppOptions, create_app, run_with_lifespan
from tivu.mail import MailModule, SmtpMailTransport
from tivu.security import SecurityModule
from tivu.sessions import SessionModule
from tivu_auth import AccountRoutes, AuthModule
from tivu_users import UsersModule

mail = MailModule(
    transport=SmtpMailTransport(hostname="smtp.example.com"),
    default_sender="accounts@example.com",
)
app = create_app(
    compose(
        DatabaseModule(config=DatabaseConfig(url="sqlite+aiosqlite:///app.db")),
        SecurityModule(),
        SessionModule(),
        mail,
        UsersModule(),
        AuthModule(routes=AccountRoutes(base_url="https://app.example.com", signup=True)),
    ),
    options=AppOptions(env=Env.from_environ(dotenv_path=".env")),
)

if __name__ == "__main__":  # `python main.py` creates and updates the tables
    asyncio.run(run_with_lifespan(app, lambda container: container.get(Migrator).migrate()))
```

Install `tivu[mail,server]` with the two modules. `tivu key:generate` writes `APP_KEY` to `.env`,
`python main.py` runs the migrations (tivu 0.0.3 has no `migrate` command) and `tivu serve`
starts the app.

| `POST /api/auth/...` | JSON body | Answer |
|---|---|---|
| `signup` | `email` | 202, always the same |
| `signup/confirm` | `token`, `name`, `password` | 201; 400 for a bad or used link |
| `password-reset` | `email` | 202, always the same |
| `password-reset/confirm` | `token`, `password` | 200; 400 for a bad or used link |
| `verify-email/send` | `email` | 202, always the same |
| `verify-email` | `query` (the query of the link) | 200; 400 for a bad link |

`signup` and `signup/confirm` exist only with `signup=True`. A password has 8 to 128
characters (`AuthConfig.password_min_length`, `password_max_length`), else the answer is 422.

An address is trimmed and lowercased, then counted, looked up and mailed in that form. The
routes take a plain address only, such as `ada+news@mail.example.org`: ASCII, a domain with
a dot, no quotes, comments or IP addresses. Everything else gets 422. That includes non-ASCII
addresses: write such a domain in its `xn--` form; a non-ASCII local part cannot use these
routes. A user whose stored address they refuse, such as `admin@localhost`, can still log in,
but needs a password reset [of your own](#reset-a-password).

The links in the mails lead to pages of your app, which send the values on:

| Mail | Link | Your page |
|---|---|---|
| sign-up | `{base_url}/confirm-signup?token=...` | asks for name and password |
| reset | `{base_url}/reset-password?token=...` | asks for the new password |
| verify | `{base_url}/verify-email?...` | sends `location.search` as `query` |

Change the paths with `signup_path`, `reset_path` and `verify_path`. There are no page
templates, and no route takes a redirect target. To change the texts:

```python
from tivu.mail import MailMessage
from tivu_auth import AccountRoutes, MailKind, default_mail


def compose_mail(kind: MailKind, to: str, link: str) -> MailMessage:
    if kind == "reset":  # also: "signup", "account_exists", "verify"
        return MailMessage(to=(to,), subject="Passwort", text=f"Neues Passwort: {link}")
    return default_mail(kind, to, link)


routes = AccountRoutes(base_url="https://app.example.com", compose_mail=compose_mail)
```

**No address is given away.** The routes that take an address answer the same, whether it has
an account or not, and look it up after the request. So sign-up asks for the address only: the
account is made when its owner opens the link and chooses the password. An address that has
an account gets a password reset link. Nobody can sign up for someone else's address.
A sign-up link works for 24 hours (`verification_ttl`); if the user is deleted in that time,
the link can make the account again.

**With a queue** (`JobsModule`), the request queues a job and a worker sends the mail: run one,
with a queue that processes share. Without a worker no mail is sent, also with the in-memory
queue. A queued job holds the address, never a token, and so does the record of a job that failed
three times. Without a
queue the web process sends after the answer, and a mail that fails is logged and lost: the
user asks again.

**CSRF:** these routes and `login` read `application/json` only, which a page on another site
cannot send without CORS. `CsrfMiddleware` applies to them as to your other routes. In
tivu 0.0.3 it leaves `/api/` out by default; a version that checks `/api/` requests with a
cookie asks a browser that has a session for the `X-CSRF-Token` header here too.

## Limits on login and mail

`login` and `token` (they count together) and the account routes are limited with
`tivu.rate`. A refused request gets 429 with `Retry-After`.

| `AuthConfig` | Default | Counts |
|---|---|---|
| `login_limit` | 10 in 15 minutes | attempts of one client address for one account; a good password resets it |
| `account_limit` | 100 in an hour | attempts for one account, from all addresses |
| `address_limit` | 100 in 15 minutes | requests of one client address, for login and for each account route |
| `mail_limit` | 3 in an hour | requests for one address, for each of sign-up, reset and verification |

One client is stopped by `login_limit` long before it can use up `account_limit`, so it
cannot lock the user out. Many addresses together can, for as long as they keep at it; the
limit fills again with time. An IPv6 address counts as its `/64` network.

For a mail, one client can ask for one less than `mail_limit` (2 by default), so it cannot
use up all of an address's mails; a few clients together can, and with a `mail_limit` of 1 so
can one. Sign-up requests do not use up
the password resets. A `+tag` or a dot can make many addresses for one mailbox, and each
counts for itself: `address_limit` is then what limits the sender.

**Behind a proxy** every client has the proxy's address, so all share one limit. Trust the
proxy's `X-Forwarded-For`:

```python
from tivu.hosting import AppOptions, MiddlewareStack, TrustedProxiesMiddleware


def configure_middleware(stack: MiddlewareStack) -> None:
    stack.prepend(TrustedProxiesMiddleware, trusted_proxies=["10.0.0.0/8"])


options = AppOptions(configure_middleware=configure_middleware)
```

**With several workers or servers** each process counts for itself. Share the counts by
composing `RateLimitModule(backend=RedisRateLimitBackend(redis))` (`tivu[redis]`);
`tivu-auth` uses the app's limiter when there is one.

The limits are on the routes. A login route of your own that calls `auth.login` has none.

**Upgrade:** `login` and `token` are now limited, so a test that logs in more than 100 times
from one address needs a higher `address_limit`. An email of more than 320 characters or a
password of more than 4096 is refused with 422.

## What ends when

Sessions, API tokens and password reset tokens hold the **stamp** of their user. The stamp is
a short text that changes with the password. `tivu-users` makes it from the password hash
(128 bits of SHA-256). It is no secret: the hash has a random salt, so someone who reads a
session store cannot get the hash or test passwords with the stamp.

| Event | Sessions | API tokens | Reset tokens |
|---|---|---|---|
| Password changed or reset | end | end | end, the used one too |
| User deactivated | refused | refused | refused |
| User deleted | end | end | end |
| Logout | that session ends | stay | stay |
| API token revoked | stay | that token ends | stay |
| Log out everywhere | end | end | end |

Things end at their next use; an open websocket keeps its user until it closes, see
[Websockets](#websockets). A deactivated
user who is activated again gets back the sessions and tokens that have not expired.

**Upgrade:** sessions and API tokens from before this version have no stamp. With
`tivu-users` they are refused, so users log in again. Old reset tokens are always refused.
Upgrade `tivu-auth` and `tivu-users` together. `create_password_reset_token` and
`verify_password_reset_token` are now async: add `await`, or the check does not run.

### Websockets

`websocket_identity` tells who a websocket is, by its `Authorization: Bearer` token or else its
session cookie, and reads the login again on each call. Give it to the broadcaster:

```python
from tivu.broadcast import Broadcaster
from tivu_auth import websocket_identity

app.container.get(Broadcaster).mount_websocket(app, identity_resolver=websocket_identity)
```

In tivu 0.0.3 this decides who the socket is when it connects. The next tivu also has
`recheck_seconds`, which asks again while the socket is open and closes it when the user
logged out, changed the password, was deactivated or lost the token:

```text
mount_websocket(app, identity_resolver=websocket_identity, recheck_seconds=60)
```

A browser sends the session cookie from any page: `mount_websocket` checks the `Origin`. In
a websocket route of your own, check it yourself, or add `CsrfMiddleware`. With a
tenant-scoped hub, wrap the function and return `(identity, tenant_id)`.

### API tokens

API tokens are kept in the table `tivu_auth_api_tokens`, so they need a database: compose
`DatabaseModule` and run the migrations (`Migrator.migrate()`, as in
[Account routes](#account-routes)). Without one, sessions work and
`issue_api_token` raises `TivuError`. Only a SHA-256 of each token is stored.

```python
token = await auth.issue_api_token(identity, name="laptop", ttl=timedelta(days=30))
# POST /api/auth/token does this too: {"email", "password", "name"}

for record in await auth.list_api_tokens(user_id):  # those that work now
    record.id, record.name, record.created_at, record.last_used_at, record.expires_at
await auth.revoke_api_token(user_id, record.id)  # False if the user has no such token
await auth.revoke_api_tokens(user_id)  # all of them
```

`last_used_at` is written at most once a minute. Expired tokens of a user are removed when
the next one is made for that user.

**Upgrade:** every API token issued before this version is refused; issue new ones.
`issue_api_token` is now async: add `await`. Run the migrations: until then,
requests with a bearer token fail. `tivu-auth` now installs `tivu[db]`. An app without a
database has no API tokens any more.

### Log out everywhere

```python
await auth.logout_everywhere(user_id)  # False: no such user
```

All sessions, API tokens and reset tokens of the user end; the password stays. To keep the
session of the current request, sign it in again, as after a password change below. A reset
link that was sent to an old address still works: call this when your app changes an address.

**Upgrade:** `tivu-users` has a new column: run the migrations before the new
version serves requests, else it cannot read users. Sessions from before the upgrade end.

### Reset a password

```python
user = await users.find_by_email(email)
token = None if user is None else await auth.create_password_reset_token(user.id)
if token is not None:  # None: no active user; answer the same in both cases
    ...  # mail a link with the token

# later, with the token from the link
await auth.reset_password(token, new_password)  # HTTP 400 if the token is used or expired
```

### Verify an email address

The [account routes](#account-routes) do this for you. In routes of your own:

```python
path = auth.create_email_verification_url(user.id, user.email)
...  # mail it with your site in front: f"https://example.com{path}"

# in the route of the link: you add it, at base_path (by default /api/auth/verify-email)
link = f"/api/auth/verify-email?{request.url.query}"
user_id = await auth.verify_email(link)  # HTTP 400 if expired or not valid
```

Give `verify_email` the `base_path` you signed, plus the query. The signature covers that text,
so `str(request.url)`, which has a scheme and a host, is refused.

The link counts for that address only: if the user has another one by now, it is refused.

**Upgrade:** `create_email_verification_url` now needs the address, and `verify_email_url` is
gone: `verify_email` also records the result, so remove your call to `mark_email_verified`.
Links mailed before the upgrade are refused; send new ones.

### Change your own password

All sessions of the user end, this one too, unless you sign it in again:

```python
await users.update_password(user_id, new_password)
identity = await users.find_by_id(user_id)  # read again: it has the new stamp
if identity is not None:
    auth.sign_in(current_session(), identity)
```

Call `auth.sign_in` also when you log a user in without `auth.login` (for example after
OAuth). With a stamp, a session where you only set the user id is refused.

### Your own `UserProvider`

- **Stamp:** give the identities of `find_by_id` and `find_by_credentials` an
  `auth_stamp: str` attribute, read with the same row as the user. A hash of a salted
  password hash works, and so does a version number as text. Use a keyed hash if your
  password hashes have no salt. If you wrap or replace identities, keep the attribute.
- **Without a stamp**, sessions and API tokens work, but a password change does **not** end
  them, and `create_password_reset_token` raises `TivuError`.
- **Reset in one step:** add `replace_password(user_id, new_password, *, auth_stamp) -> bool`
  (see `tivu_auth.PasswordReplacer`): change the password only if the user is active and
  still has that stamp, in one `UPDATE`. Without it, `reset_password` raises `TivuError`.
  You can call `verify_password_reset_token` and change the password yourself, but then two
  requests with the same token can both succeed.
- **Account routes:** add `find_account(email)` and `register(email=, name=, password=)`
  (see `tivu_auth.AccountProvider`), `replace_password` and `mark_email_verified`. Else the
  app does not start. `find_account` returns the stored address: mail goes there.
- **Log out everywhere:** `logout_everywhere` needs `log_out_everywhere(user_id) -> bool`
  (see `tivu_auth.SessionEnder`): change the stamp without changing the password.
- **Email verification:** `verify_email` needs `mark_email_verified(user_id, *, email) -> bool`
  (see `tivu_auth.EmailVerifier`): record it only if the user still has that address.

## Development

```bash
uv sync --locked
uv run ruff format --check .
uv run ruff check .
uv run ty check
uv run pytest
uv build --package tivu-users
uv build --package tivu-auth
python3 scripts/smoke_wheels.py
```

The last command installs the built packages into a new environment outside the repository, with
tivu from PyPI, and uses them in an app: CI runs it, and a release runs it on the files that it
publishes.
