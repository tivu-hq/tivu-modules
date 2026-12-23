"""Domain models and identity representation for ``tivu_users``."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from typing import Any


@dataclass(frozen=True, slots=True)
class UserIdentity:
    """Immutable authenticated identity implementing :class:`tivu.security.Identity`."""

    id: str
    email: str = ""
    name: str = ""
    roles: frozenset[str] = frozenset()
    permissions: frozenset[str] = frozenset()
    is_authenticated: bool = True
    auth_stamp: str | None = None
    """Changes with the password, and at a logout everywhere, so that ``tivu-auth``
    can end sessions and tokens."""

    def has_role(self, role: str) -> bool:
        """Return True if this identity carries ``role``."""
        return role in self.roles

    def has_permission(self, permission: str) -> bool:
        """Return True if this identity carries ``permission``."""
        return permission in self.permissions


@dataclass(frozen=True, slots=True)
class User:
    """Immutable persisted user record."""

    id: str
    email: str
    name: str
    password_hash: str = field(repr=False)
    roles: frozenset[str]
    permissions: frozenset[str]
    is_active: bool = True
    email_verified_at: datetime | None = None
    created_at: datetime | None = None
    auth_nonce: str = field(default="", repr=False)
    """A random value that changes to end all logins without a new password."""

    def to_identity(self) -> UserIdentity:
        """Convert this user record into a :class:`UserIdentity`."""
        return UserIdentity(
            id=self.id,
            email=self.email,
            name=self.name,
            roles=self.roles,
            permissions=self.permissions,
            is_authenticated=True,
            # The hash has a random salt, so its digest says nothing about the password.
            auth_stamp=sha256(f"{self.password_hash}{self.auth_nonce}".encode()).hexdigest()[:32],
        )

    def to_public_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict of public user fields, omitting ``password_hash``."""
        return {
            "id": self.id,
            "email": self.email,
            "name": self.name,
            "roles": sorted(self.roles),
            "permissions": sorted(self.permissions),
            "is_active": self.is_active,
            "email_verified_at": (
                self.email_verified_at.isoformat() if self.email_verified_at is not None else None
            ),
            "created_at": self.created_at.isoformat() if self.created_at is not None else None,
        }
