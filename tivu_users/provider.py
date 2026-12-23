"""Database-backed UserProvider implementation for ``tivu_users``."""

from __future__ import annotations

import json
import secrets
import uuid
from collections.abc import Iterable, Mapping
from hmac import compare_digest
from typing import Any

import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
from tivu.core import Clock, SystemClock
from tivu.db import Database, Query
from tivu.security import PasswordHasher
from tivu.support import HttpError

from tivu_users.migrations import USERS_TABLE
from tivu_users.models import User, UserIdentity


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _encode_str_set(values: Iterable[str]) -> str:
    return json.dumps(sorted(set(values)))


def _decode_str_set(raw: Any) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return frozenset(str(item) for item in parsed)
        return frozenset()
    if isinstance(raw, (list, tuple, set, frozenset)):
        return frozenset(str(item) for item in raw)
    return frozenset()


def _row_to_user(row: Mapping[str, Any]) -> User:
    return User(
        id=str(row["id"]),
        email=str(row["email"]),
        name=str(row["name"]),
        password_hash=str(row["password_hash"]),
        roles=_decode_str_set(row.get("roles_json")),
        permissions=_decode_str_set(row.get("permissions_json")),
        is_active=bool(row["is_active"]),
        email_verified_at=row["email_verified_at"],
        created_at=row["created_at"],
        auth_nonce=str(row["auth_nonce"]),
    )


class DatabaseUserProvider:
    """Database-backed :class:`tivu.security.UserProvider` and user repository."""

    __slots__ = ("_clock", "_db", "_dummy_hash", "_hasher")

    def __init__(
        self,
        db: Database,
        hasher: PasswordHasher,
        clock: Clock | None = None,
    ) -> None:
        self._db = db
        self._hasher = hasher
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._dummy_hash: str | None = None

    def _users(self) -> Query:
        moment = sa.DateTime(timezone=True)
        return self._db.table(USERS_TABLE).with_types(
            {"email_verified_at": moment, "created_at": moment}
        )

    async def create_user(
        self,
        *,
        email: str,
        name: str,
        password: str,
        roles: Iterable[str] = (),
        permissions: Iterable[str] = (),
    ) -> User:
        """Create and persist a new user with a hashed password.

        Normalizes ``email`` to lowercase/stripped and raises HTTP 409 on duplicates.
        """
        normalized_email = _normalize_email(email)
        existing = await self.find_by_email(normalized_email)
        if existing is not None:
            raise HttpError(409, "Conflict", detail="Email already registered")

        user_id = str(uuid.uuid4())
        password_hash = await self._hasher.hash(password)
        role_set = frozenset(roles)
        permission_set = frozenset(permissions)
        created_at = self._clock.now()

        payload = {
            "id": user_id,
            "email": normalized_email,
            "name": name,
            "password_hash": password_hash,
            "roles_json": _encode_str_set(role_set),
            "permissions_json": _encode_str_set(permission_set),
            "is_active": True,
            "email_verified_at": None,
            "created_at": created_at,
        }
        try:
            await self._users().insert(payload)
        except IntegrityError as exc:
            raise HttpError(409, "Conflict", detail="Email already registered") from exc

        return User(
            id=user_id,
            email=normalized_email,
            name=name,
            password_hash=password_hash,
            roles=role_set,
            permissions=permission_set,
            is_active=True,
            email_verified_at=None,
            created_at=created_at,
        )

    async def find_account(self, email: str) -> tuple[str, str] | None:
        """Return the id and the stored address of the active user with ``email``."""
        user = await self.find_by_email(email)
        if user is None or not user.is_active:
            return None
        return user.id, user.email

    async def register(self, *, email: str, name: str, password: str) -> str | None:
        """Create a user whose address is verified, or return None if it is taken."""
        try:
            user = await self.create_user(email=email, name=name, password=password)
        except HttpError as exc:
            if exc.status_code == 409:
                return None
            raise
        await self.mark_email_verified(user.id)
        return user.id

    async def find_by_id(self, user_id: str) -> UserIdentity | None:
        """Resolve an active :class:`UserIdentity` by user identifier."""
        user = await self.get_user(user_id)
        if user is None or not user.is_active:
            return None
        return user.to_identity()

    async def get_user(self, user_id: str) -> User | None:
        """Return the full :class:`User` record for ``user_id``, or None."""
        row = await self._users().where("id", user_id).first()
        return _row_to_user(row) if row is not None else None

    async def find_by_email(self, email: str) -> User | None:
        """Return the :class:`User` matching ``email`` (case-insensitive), or None."""
        normalized_email = _normalize_email(email)
        if "\x00" in normalized_email:  # no address has one, and PostgreSQL refuses the query
            return None
        row = await self._users().where("email", normalized_email).first()
        return _row_to_user(row) if row is not None else None

    async def _get_dummy_hash(self) -> str:
        if self._dummy_hash is None:
            self._dummy_hash = await self._hasher.hash("__tivu_dummy_password__")
        return self._dummy_hash

    async def find_by_credentials(
        self,
        credentials: Mapping[str, Any],
    ) -> UserIdentity | None:
        """Verify email and password credentials for an active user."""
        raw_email = credentials.get("email")
        raw_password = credentials.get("password")
        if not isinstance(raw_email, str) or not isinstance(raw_password, str):
            return None
        if not raw_email.strip() or not raw_password:
            return None

        user = await self.find_by_email(raw_email)
        if user is None or not user.is_active:
            dummy = await self._get_dummy_hash()
            await self._hasher.verify(raw_password, dummy)
            return None

        if not await self._hasher.verify(raw_password, user.password_hash):
            return None
        return user.to_identity()

    async def list_users(self) -> list[User]:
        """Return all persisted users ordered by creation timestamp and id."""
        rows = await self._users().order_by("created_at", "asc").order_by("id", "asc").get()
        return [_row_to_user(row) for row in rows]

    async def update_user(
        self,
        user_id: str,
        *,
        name: str | None = None,
        roles: Iterable[str] | None = None,
        permissions: Iterable[str] | None = None,
        is_active: bool | None = None,
    ) -> User | None:
        """Update selected fields on ``user_id`` and return the updated :class:`User`."""
        changes: dict[str, Any] = {}
        if name is not None:
            changes["name"] = name
        if roles is not None:
            changes["roles_json"] = _encode_str_set(roles)
        if permissions is not None:
            changes["permissions_json"] = _encode_str_set(permissions)
        if is_active is not None:
            changes["is_active"] = is_active

        if changes:
            updated = await self._users().where("id", user_id).update(changes)
            if updated == 0:
                return None

        return await self.get_user(user_id)

    async def mark_email_verified(self, user_id: str, *, email: str | None = None) -> bool:
        """Record ``email_verified_at`` for ``user_id`` using the configured clock.

        With ``email``, only if that is still the address of the user, who is active.
        """
        query = self._users().where("id", user_id)
        if email is not None:
            query = query.where("email", _normalize_email(email)).where("is_active", True)
        return await query.update({"email_verified_at": self._clock.now()}) > 0

    async def update_password(self, user_id: str, new_password: str) -> bool:
        """Hash ``new_password`` and persist it for ``user_id``."""
        password_hash = await self._hasher.hash(new_password)
        updated = await self._users().where("id", user_id).update({"password_hash": password_hash})
        return updated > 0

    async def replace_password(self, user_id: str, new_password: str, *, auth_stamp: str) -> bool:
        """Change the password only if the user is active and still has ``auth_stamp``.

        Of two calls with the same stamp, at most one changes the password.
        """
        user = await self.get_user(user_id)
        if user is None or not user.is_active:
            return False
        current = user.to_identity().auth_stamp
        if current is None or not compare_digest(current.encode(), auth_stamp.encode()):
            return False
        password_hash = await self._hasher.hash(new_password)
        updated = (
            await self._users()
            .where("id", user_id)
            .where("password_hash", user.password_hash)
            .where("auth_nonce", user.auth_nonce)
            .where("is_active", True)
            .update({"password_hash": password_hash})
        )
        return updated > 0

    async def log_out_everywhere(self, user_id: str) -> bool:
        """End all sessions, API tokens and reset tokens of ``user_id``, not the password."""
        nonce = secrets.token_hex(16)
        return await self._users().where("id", user_id).update({"auth_nonce": nonce}) > 0

    async def delete_user(self, user_id: str) -> bool:
        """Delete ``user_id`` from ``tivu_users`` and return whether a row was removed."""
        deleted = await self._users().where("id", user_id).delete()
        return deleted > 0
