"""The app that smoke_wheels.py runs as ``main.py`` in a clean environment.

It composes the installed modules as the README says, with one protected page of its own.
``python main.py`` checks what was installed, migrates and makes the user; ``tivu serve``
serves ``app``. It sees only the installed packages, never the repository.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import pkgutil
import sys
from collections.abc import Mapping
from importlib.metadata import entry_points, version
from pathlib import Path
from typing import Any

from fastapi import Depends
from tivu.core import Container, Env, Module, ModuleMeta, ServiceCollection, compose
from tivu.db import DatabaseConfig, DatabaseModule, Migrator
from tivu.hosting import AppOptions, Router, create_app, run_with_lifespan
from tivu.security import Authorize, BasicIdentity, Gate, SecurityModule, UserProvider
from tivu.sessions import SessionModule

EMAIL, PASSWORD = "ada@example.com", "correct horse battery"
PERMISSION = "users.manage"
# Such as {"tivu-auth": "0.0.1"}: the wheels that smoke_wheels.py installed.
EXPECTED: dict[str, str] = json.loads(os.environ["SMOKE_EXPECTED"])


def check(ok: bool, message: str) -> None:
    if not ok:
        sys.exit(f"error: {message}")


def installed_modules() -> dict[str, type[Module]]:
    """The module classes of the installed wheels, by their entry points."""
    found: dict[str, type[Module]] = {}
    for point in entry_points(group="tivu.modules"):
        found[f"tivu-{point.name}"] = point.load()
    check(set(found) == set(EXPECTED), f"entry points {sorted(found)}, not {sorted(EXPECTED)}")
    return found


def check_packages(modules: Mapping[str, type[Module]]) -> None:
    for name, expected in EXPECTED.items():
        package = importlib.import_module(name.replace("-", "_"))
        # Every file, also one that only an app imports later.
        for info in pkgutil.walk_packages(package.__path__, f"{package.__name__}."):
            importlib.import_module(info.name)
        folder = Path(str(package.__file__)).resolve().parent
        installed = folder.is_relative_to(Path(sys.prefix).resolve())
        check(installed, f"{name} is imported from {folder}")
        reported = {"module": modules[name].meta.version, "package": version(name)}
        for where, value in reported.items():
            check(value == expected, f"{name}: the {where} says {value}, the wheel {expected}")


class OwnUsersModule(Module):
    """A ``UserProvider`` of the app: what tivu-auth needs when tivu-users is not there."""

    meta = ModuleMeta(name="own_users", version="0")

    def configure_services(self, services: ServiceCollection) -> None:
        services.add_instance(UserProvider, self)

    async def find_by_id(self, user_id: str) -> BasicIdentity | None:
        return BasicIdentity("1", permissions=frozenset({PERMISSION})) if user_id == "1" else None

    async def find_by_credentials(self, credentials: Mapping[str, Any]) -> BasicIdentity | None:
        good = dict(credentials) == {"email": EMAIL, "password": PASSWORD}
        return await self.find_by_id("1") if good else None


class PrivateModule(Module):
    meta = ModuleMeta(name="private", version="0")

    async def on_startup(self, container: Container) -> None:
        # An app says what a permission of a user allows; no module does that.
        gate = container.get(Gate)
        gate.define(PERMISSION, lambda identity: PERMISSION in identity.permissions)

    def register_api_routes(self, router: Router) -> None:
        async def private() -> dict[str, str]:
            return {"page": "private"}

        router.group("/private").dependencies(Depends(Authorize(PERMISSION))).get(
            "/", private, name="private"
        )


MODULES = installed_modules()
own_users = () if "tivu-users" in MODULES else (OwnUsersModule(),)
app = create_app(
    compose(
        DatabaseModule(config=DatabaseConfig(url="sqlite+aiosqlite:///app.db")),
        SecurityModule(),
        SessionModule(),
        *own_users,
        *(module() for _, module in sorted(MODULES.items(), reverse=True)),  # users first
        PrivateModule(),
    ),
    options=AppOptions(env=Env.from_environ(dotenv_path=".env")),
)


async def prepare(container: Container) -> None:
    await container.get(Migrator).migrate()
    if "tivu-users" not in MODULES:
        return
    from tivu_users import DatabaseUserProvider

    users = container.get(DatabaseUserProvider)
    await users.create_user(email=EMAIL, name="Ada", password=PASSWORD, permissions=[PERMISSION])
    found = await users.find_by_credentials({"email": EMAIL, "password": PASSWORD})
    check(found is not None, "tivu-users does not find the user it made")


if __name__ == "__main__":
    check_packages(MODULES)
    asyncio.run(run_with_lifespan(app, prepare))
