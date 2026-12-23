"""Database migrations owned by ``tivu_users``."""

from __future__ import annotations

from tivu.db import Blueprint, Migration, SchemaBuilder

USERS_TABLE = "tivu_users"


async def _create_users_table(schema: SchemaBuilder) -> None:
    def _define(bp: Blueprint) -> None:
        bp.string("id", 64, unique=True)
        bp.string("email", 255, unique=True)
        bp.string("name", 255)
        bp.string("password_hash", 512)
        bp.text("roles_json", default="[]")
        bp.text("permissions_json", default="[]")
        bp.boolean("is_active", default=True)
        bp.datetime("email_verified_at", nullable=True)
        bp.datetime("created_at", nullable=False)

    await schema.create(USERS_TABLE, _define)


async def _add_auth_nonce(schema: SchemaBuilder) -> None:
    def _define(bp: Blueprint) -> None:
        bp.string("auth_nonce", 32, default="")

    await schema.alter(USERS_TABLE, _define)


def users_migrations() -> tuple[Migration, ...]:
    """Return the forward-only schema migrations owned by ``tivu_users``."""
    return (
        Migration(
            id="0001_create_tivu_users",
            owner="tivu_users",
            up=_create_users_table,
        ),
        Migration(
            id="0002_add_auth_nonce",
            owner="tivu_users",
            up=_add_auth_nonce,
            after=("tivu_users:0001_create_tivu_users",),
        ),
    )
