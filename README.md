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
