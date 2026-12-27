"""Backend authorization checks shared by every privileged service entry point.

The UI never decides privileges: services re-load the actor from the database,
verify the role/status and validate the server-side session token (and its
re-authentication elevation) on every sensitive call.
"""
from __future__ import annotations

from . import session_manager
from .db import get_db


class AuthorizationError(PermissionError):
    """Raised when an actor is not allowed to perform a privileged action."""


def require_active_admin(db, user_id) -> dict:
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        raise AuthorizationError("Only an active designated administrator can perform this action.")
    user = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not user or user.get("role") != "Administrator" or user.get("status") != "Active":
        raise AuthorizationError("Only an active designated administrator can perform this action.")
    return user


def require_session(db, session_token: str | None, *, user_id: int | None = None,
                    elevated: bool = False):
    if not session_token:
        raise AuthorizationError("A valid session is required. Please sign in again.")
    row = session_manager.validate_session(str(session_token), touch=False, db=db)
    if not row:
        raise AuthorizationError("Your session is invalid, expired or revoked. Please sign in again.")
    if user_id is not None and int(row["user_id"]) != int(user_id):
        raise AuthorizationError("This session belongs to a different account.")
    if elevated and not session_manager.is_elevated(row, row["user_id"]):
        raise AuthorizationError(
            "Re-authentication required: confirm this sensitive action with your authenticator code.")
    return row


def authorize_admin_action(db, admin: dict | None, session_token: str | None, *,
                           elevated: bool = True, action: str = "this action"):
    """Return (fresh_admin_row, session_row) or raise AuthorizationError."""
    db = db or get_db()
    admin_id = (admin or {}).get("id")
    fresh = require_active_admin(db, admin_id)
    session = require_session(db, session_token, user_id=fresh["id"], elevated=elevated)
    return fresh, session


def check_admin_action(db, admin: dict | None, session_token: str | None, *,
                       elevated: bool = True) -> tuple[bool, dict | None, dict | None, str]:
    try:
        fresh, session = authorize_admin_action(db, admin, session_token, elevated=elevated)
        return True, fresh, session, ""
    except AuthorizationError as exc:
        return False, None, None, str(exc)


def require_local_user_session(db, user_id: int, session_token: str | None, *, elevated: bool = False):
    """Any active signed-in user (used for operations such as changing a password)."""
    db = db or get_db()
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        raise AuthorizationError("Account not found.")
    user = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not user or user.get("status") != "Active":
        raise AuthorizationError("This account is not active.")
    session = require_session(db, session_token, user_id=uid, elevated=elevated)
    return user, session
