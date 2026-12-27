"""Server-side session management with hashed tokens, expiry, revocation and elevation."""
from __future__ import annotations

import datetime as _dt
import hashlib
import os
import secrets

from .db import get_db, get_db as _get_db  # noqa: F401

ABSOLUTE_SESSION_HOURS = int(os.environ.get("FILESHARE_SESSION_HOURS", "12"))
DEFAULT_IDLE_MINUTES = int(os.environ.get("FILESHARE_SESSION_IDLE_MINUTES", "30"))
ELEVATION_MINUTES = int(os.environ.get("FILESHARE_REAUTH_MINUTES", "5"))
_FMT = "%Y-%m-%d %H:%M:%S"


def _now() -> _dt.datetime:
    return _dt.datetime.now()


def _fmt(dt: _dt.datetime) -> str:
    return dt.strftime(_FMT)


def _parse(value: str) -> _dt.datetime | None:
    try:
        return _dt.datetime.strptime(value or "", _FMT)
    except Exception:
        return None


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(user_id: int, *, idle_minutes: int | None = None, device_id: str = "",
                   elevated: bool = False, db=None) -> str:
    """Create a session and return the opaque token (only its SHA-256 hash is stored).

    ``elevated=True`` is used only by the authentication service after a second
    factor was verified; it opens the short re-authentication window for
    sensitive administrator actions.
    """
    db = db or get_db()
    token = secrets.token_urlsafe(32)
    now = _now()
    idle = int(idle_minutes or DEFAULT_IDLE_MINUTES)
    idle = max(1, min(240, idle))
    elevated_until = _fmt(now + _dt.timedelta(minutes=ELEVATION_MINUTES)) if elevated else ""
    db.execute(
        "INSERT INTO sessions(token_hash,user_id,created_at,last_seen_at,expires_at,idle_expires_at,elevated_until,device_id)"
        " VALUES(?,?,?,?,?,?,?,?)",
        (_hash_token(token), int(user_id), _fmt(now), _fmt(now),
         _fmt(now + _dt.timedelta(hours=ABSOLUTE_SESSION_HOURS)),
         _fmt(now + _dt.timedelta(minutes=idle)), elevated_until, device_id or ""),
    )
    return token


def _load(token: str, db=None) -> dict | None:
    if not token:
        return None
    db = db or get_db()
    return db.one("SELECT * FROM sessions WHERE token_hash=?", (_hash_token(token),))


def validate_session(token: str, *, touch: bool = True, idle_minutes: int | None = None,
                     db=None) -> dict | None:
    """Return the session row (with ``user``) when active; expired sessions are revoked."""
    db = db or get_db()
    row = _load(token, db)
    if not row:
        return None
    now = _now()
    if row.get("revoked_at"):
        return None
    expires = _parse(row.get("expires_at"))
    idle_exp = _parse(row.get("idle_expires_at"))
    if not expires or expires <= now or (idle_exp and idle_exp <= now):
        db.execute("UPDATE sessions SET revoked_at=? WHERE id=? AND revoked_at=''", (_fmt(now), row["id"]))
        return None
    user = db.one("SELECT * FROM users WHERE id=?", (row["user_id"],))
    if not user or user.get("status") != "Active":
        return None
    if touch:
        idle = int(idle_minutes or DEFAULT_IDLE_MINUTES)
        idle = max(1, min(240, idle))
        new_idle = _fmt(now + _dt.timedelta(minutes=idle))
        db.execute("UPDATE sessions SET last_seen_at=?, idle_expires_at=? WHERE id=? AND revoked_at=''",
                   (_fmt(now), new_idle, row["id"]))
        row["last_seen_at"] = _fmt(now)
        row["idle_expires_at"] = new_idle
    row["user"] = user
    return row


def revoke_session(token: str, db=None) -> bool:
    if not token:
        return False
    db = db or get_db()
    row = _load(token, db)
    if not row:
        return False
    db.execute("UPDATE sessions SET revoked_at=? WHERE id=? AND revoked_at=''", (_fmt(_now()), row["id"]))
    return True


def revoke_all_for_user(user_id: int, *, keep_token: str | None = None, db=None) -> int:
    db = db or get_db()
    rows = db.query("SELECT id, token_hash FROM sessions WHERE user_id=? AND revoked_at=''", (int(user_id),))
    keep_hash = _hash_token(keep_token) if keep_token else None
    count = 0
    for row in rows:
        if keep_hash and row["token_hash"] == keep_hash:
            continue
        db.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (_fmt(_now()), row["id"]))
        count += 1
    return count


def mark_elevated(token: str, *, minutes: int | None = None, db=None) -> bool:
    """Mark a valid session as recently re-authenticated for sensitive actions."""
    db = db or get_db()
    row = _load(token, db)
    if not row or row.get("revoked_at"):
        return False
    now = _now()
    expires = _parse(row.get("expires_at"))
    if not expires or expires <= now:
        return False
    until = min(expires, now + _dt.timedelta(minutes=int(minutes or ELEVATION_MINUTES)))
    db.execute("UPDATE sessions SET elevated_until=? WHERE id=?", (_fmt(until), row["id"]))
    return True


def is_elevated(session: dict | None, user_id: int | None = None) -> bool:
    if not session or session.get("revoked_at"):
        return False
    if user_id is not None and int(session.get("user_id", -1)) != int(user_id):
        return False
    until = _parse(session.get("elevated_until") or "")
    if not until or until <= _now():
        return False
    expires = _parse(session.get("expires_at") or "")
    return bool(expires and expires > _now())


def cleanup_expired(db=None) -> int:
    db = db or get_db()
    now = _fmt(_now())
    rows = db.query("SELECT id, expires_at, idle_expires_at FROM sessions WHERE revoked_at=''")
    n = 0
    for row in rows:
        exp = _parse(row.get("expires_at"))
        idle = _parse(row.get("idle_expires_at"))
        if (exp and exp <= _now()) or (idle and idle <= _now()):
            db.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (now, row["id"]))
            n += 1
    return n
