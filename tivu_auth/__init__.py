"""Official tivu authentication module (tivu-auth)."""

from __future__ import annotations

from tivu_auth.middleware import AuthMiddleware
from tivu_auth.migrations import auth_migrations
from tivu_auth.module import AuthModule
from tivu_auth.service import (
    AuthConfig,
    AuthService,
    EmailVerifier,
    PasswordReplacer,
    SessionEnder,
)
from tivu_auth.tokens import ApiToken

__all__ = [
    "ApiToken",
    "AuthConfig",
    "AuthMiddleware",
    "AuthModule",
    "AuthService",
    "EmailVerifier",
    "PasswordReplacer",
    "SessionEnder",
    "auth_migrations",
]
