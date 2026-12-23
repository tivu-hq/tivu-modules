"""Who a websocket is, read from where the login is kept."""

from __future__ import annotations

from fastapi import WebSocket
from tivu.core import current_container
from tivu.security import AnonymousIdentity, Identity
from tivu.sessions import SessionConfig, SessionStore

from tivu_auth.middleware import extract_bearer_token
from tivu_auth.service import AuthService, stamp_is_current


async def websocket_identity(websocket: WebSocket) -> Identity:
    """Return the user of ``websocket``, by its API token or else its session cookie.

    It reads the login again on each call, so it can be the ``identity_resolver``
    of ``Broadcaster.mount_websocket``: once a user logged out, changed the
    password, was deactivated or lost the token, it returns an anonymous identity.
    It does not check the ``Origin``.
    """
    container = current_container()
    auth = container.get(AuthService)
    token = extract_bearer_token(websocket.headers)
    if token is not None:
        return await auth.verify_api_token(token) or AnonymousIdentity()
    sessions = container.get(SessionConfig)
    record = await container.get(SessionStore).load(
        websocket.cookies.get(sessions.cookie_name, ""),
        idle_ttl=sessions.idle_ttl,
        absolute_ttl=sessions.absolute_ttl,
    )
    data = record.data if record else {}
    user_id = data.get(auth.config.session_user_key)
    if not isinstance(user_id, str) or not user_id:
        return AnonymousIdentity()
    user = await auth.user_provider.find_by_id(user_id)
    if (
        user is None
        or not user.is_authenticated
        or not stamp_is_current(user, data.get(auth.config.session_stamp_key))
    ):
        return AnonymousIdentity()
    return user
