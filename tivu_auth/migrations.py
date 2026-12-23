"""Database migrations owned by ``tivu_auth``."""

from __future__ import annotations

from tivu.db import Blueprint, Migration, SchemaBuilder

TOKENS_TABLE = "tivu_auth_api_tokens"


async def _create_api_tokens_table(schema: SchemaBuilder) -> None:
    def _define(bp: Blueprint) -> None:
        bp.string("id", 32, unique=True)
        bp.string("token_hash", 64, unique=True)
        bp.string("user_id", 255)
        bp.string("name", 255)
        bp.string("stamp", 255, nullable=True)
        bp.datetime("created_at")
        bp.datetime("expires_at")
        bp.datetime("last_used_at", nullable=True)
        bp.index("user_id")

    await schema.create(TOKENS_TABLE, _define)


def auth_migrations() -> tuple[Migration, ...]:
    """Return the forward-only schema migrations owned by ``tivu_auth``."""
    return (
        Migration(id="0001_create_api_tokens", owner="tivu_auth", up=_create_api_tokens_table),
    )
