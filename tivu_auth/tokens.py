"""The records of the API tokens: one row for each token, with a hash of it."""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Any

import sqlalchemy as sa
from tivu.db import Database, Query

from tivu_auth.migrations import TOKENS_TABLE

NAME_MAX_LENGTH = 255
# A token in steady use costs one write in this time, not one for each request.
_TOUCH_AFTER = timedelta(minutes=1)


@dataclass(frozen=True, slots=True)
class ApiToken:
    """What is known about one API token. The token itself is not kept."""

    id: str
    name: str
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None
    stamp: str | None = None


def _token_hash(token: str) -> str:
    # The token is 256 random bits, so a fast hash without a salt is enough.
    return sha256(token.encode(errors="surrogatepass")).hexdigest()


def _to_token(row: Mapping[str, Any]) -> ApiToken:
    fields = ("id", "name", "created_at", "expires_at", "last_used_at", "stamp")
    return ApiToken(**{name: row[name] for name in fields})


class TokenStore:
    """Reads and writes the API token table."""

    __slots__ = ("_db",)

    def __init__(self, db: Database) -> None:
        self._db = db

    def _tokens(self) -> Query:
        moment = sa.DateTime(timezone=True)
        return self._db.table(TOKENS_TABLE).with_types(
            {"created_at": moment, "expires_at": moment, "last_used_at": moment}
        )

    async def add(
        self, user_id: str, *, name: str, stamp: str | None, now: datetime, ttl: timedelta
    ) -> str:
        """Record a new token of ``user_id`` and return it. It is not readable later."""
        if len(name) > NAME_MAX_LENGTH:
            raise ValueError(f"the name of a token has at most {NAME_MAX_LENGTH} characters")
        await self._tokens().where("user_id", user_id).where("expires_at", "<=", now).delete()
        token = secrets.token_urlsafe(32)
        await self._tokens().insert(
            {
                "id": secrets.token_hex(16),
                "token_hash": _token_hash(token),
                "user_id": user_id,
                "name": name,
                "stamp": stamp,
                "created_at": now,
                "expires_at": now + ttl,
                "last_used_at": None,
            }
        )
        return token

    async def find(self, token: str, *, now: datetime) -> tuple[str, ApiToken] | None:
        """Return the user id and the record of a token that has not expired."""
        row = await self._tokens().where("token_hash", _token_hash(token)).first()
        if row is None or row["expires_at"] <= now:
            return None
        return row["user_id"], _to_token(row)

    async def touch(self, record: ApiToken, *, now: datetime) -> None:
        """Set ``last_used_at``, unless it was set a moment ago."""
        if record.last_used_at is None or now - record.last_used_at >= _TOUCH_AFTER:
            await self._tokens().where("id", record.id).update({"last_used_at": now})

    async def of_user(self, user_id: str, *, now: datetime) -> list[ApiToken]:
        query = self._tokens().where("user_id", user_id)
        rows = await query.order_by("created_at", "asc").order_by("id", "asc").get()
        return [_to_token(row) for row in rows if row["expires_at"] > now]

    async def delete(self, user_id: str, token_id: str | None = None) -> int:
        """Delete one token of ``user_id``, or all of them, and return how many."""
        query = self._tokens().where("user_id", user_id)
        if token_id is not None:
            query = query.where("id", token_id)
        return await query.delete()
