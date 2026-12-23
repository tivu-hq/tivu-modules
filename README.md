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

Things end at their next use; an open websocket keeps its user until it closes. A deactivated
user who is activated again gets back the sessions and tokens that have not expired.

**Upgrade:** sessions and API tokens from before this version have no stamp. With
`tivu-users` they are refused, so users log in again. Old reset tokens are always refused.
Upgrade `tivu-auth` and `tivu-users` together. `create_password_reset_token` and
`verify_password_reset_token` are now async: add `await`, or the check does not run.

### API tokens

API tokens are kept in the table `tivu_auth_api_tokens`, so they need a database: compose
`DatabaseModule` and run `python main.py migrate`. Without one, sessions work and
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
`issue_api_token` is now async: add `await`. Run `python main.py migrate`: until then,
requests with a bearer token fail. `tivu-auth` now installs `tivu[db]`.

### Log out everywhere

```python
await auth.logout_everywhere(user_id)  # False: no such user
```

All sessions, API tokens and reset tokens of the user end; the password stays. To keep the
session of the current request, sign it in again, as after a password change below.

**Upgrade:** `tivu-users` has a new column: run `python main.py migrate` before the new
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
```
