"""UsersModule: registers migrations, DatabaseUserProvider, UserProvider, and user API routes."""

from __future__ import annotations

from importlib.metadata import version
from typing import Annotated, Any

from fastapi import Depends, Response
from tivu.core import Clock, Module, ModuleMeta, ServiceCollection
from tivu.db import MIGRATIONS, Database
from tivu.hosting import Inject, Results, Router
from tivu.security import Authorize, PasswordHasher, UserProvider
from tivu.support import HttpError

from tivu_users.migrations import users_migrations
from tivu_users.provider import DatabaseUserProvider


class UsersModule(Module):
    """Official Tivu module providing database-backed users and management endpoints."""

    meta = ModuleMeta(
        name="tivu_users",
        version=version("tivu-users"),
        depends_on=("tivu_db", "tivu_security"),
    )

    def configure_services(self, services: ServiceCollection) -> None:
        for migration in users_migrations():
            services.contribute(MIGRATIONS, migration)

        services.add_factory(
            DatabaseUserProvider,
            lambda r: DatabaseUserProvider(
                r.get(Database),
                r.get(PasswordHasher),
                clock=r.get_optional(Clock),
            ),
        )
        services.add_factory(
            UserProvider,
            lambda r: r.get(DatabaseUserProvider),
        )

    def register_api_routes(self, router: Router) -> None:
        users_router = (
            router.prefix("/users").tags("users").dependencies(Depends(Authorize("users.manage")))
        )

        @users_router.get("/", name="users.index")
        async def list_users(
            provider: Annotated[DatabaseUserProvider, Inject(DatabaseUserProvider)],
        ) -> dict[str, Any]:
            users = await provider.list_users()
            return {"users": [user.to_public_dict() for user in users]}

        @users_router.get("/{user_id}", name="users.show")
        async def show_user(
            user_id: str,
            provider: Annotated[DatabaseUserProvider, Inject(DatabaseUserProvider)],
        ) -> dict[str, Any]:
            user = await provider.get_user(user_id)
            if user is None:
                raise HttpError(404, "Not Found", detail="User not found")
            return user.to_public_dict()

        @users_router.delete("/{user_id}", name="users.destroy")
        async def delete_user(
            user_id: str,
            provider: Annotated[DatabaseUserProvider, Inject(DatabaseUserProvider)],
        ) -> Response:
            deleted = await provider.delete_user(user_id)
            if not deleted:
                raise HttpError(404, "Not Found", detail="User not found")
            return Results.no_content()
