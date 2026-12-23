"""Official tivu authentication module (tivu-auth)."""

from __future__ import annotations

from tivu_auth.accounts import AccountProvider, AccountRoutes, MailKind, default_mail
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
from tivu_auth.websocket import websocket_identity

__all__ = [
    "AccountProvider",
    "AccountRoutes",
    "ApiToken",
    "AuthConfig",
    "AuthMiddleware",
    "AuthModule",
    "AuthService",
    "EmailVerifier",
    "MailKind",
    "PasswordReplacer",
    "SessionEnder",
    "auth_migrations",
    "default_mail",
    "websocket_identity",
]
