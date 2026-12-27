"""Brute-force / login-attack protection: throttling, temporary account lockouts and timing equalisation."""
from __future__ import annotations

import datetime as _dt
import hashlib
import os
import time

from .db import get_db
from .security import hash_password, verify_password

_FMT = "%Y-%m-%d %H:%M:%S"
DEFAULT_THRESHOLD = int(os.environ.get("FILESHARE_LOCKOUT_THRESHOLD", "5"))
DEFAULT_LOCKOUT_SECONDS = int(os.environ.get("FILESHARE_LOCKOUT_SECONDS", "300"))
MAX_LOCKOUT_SECONDS = int(os.environ.get("FILESHARE_LOCKOUT_MAX_SECONDS", "1800"))
WINDOW_SECONDS = 900
AUTH_DELAY_CAP = float(os.environ.get("FILESHARE_AUTH_DELAY_CAP", "1.5"))
REGISTRATION_LIMIT = int(os.environ.get("FILESHARE_REGISTRATION_LIMIT", "5"))
REGISTRATION_WINDOW_MINUTES = 10

# A fixed dummy Argon2id hash used to equalise timing for unknown identifiers.
_DUMMY_SALT, _DUMMY_HASH = hash_password("fileshare-dummy-password-for-timing-only")


def _now() -> _dt.datetime:
    return _dt.datetime.now()


def _fmt(dt: _dt.datetime) -> str:
    return dt.strftime(_FMT)


def _parse(value: str | None) -> _dt.datetime | None:
    try:
        return _dt.datetime.strptime(value or "", _FMT)
    except Exception:
        return None


def identifier_digest(identifier: str) -> str:
    """Pseudonymous identifier stored in attempt logs (avoids keeping raw usernames)."""
    return hashlib.sha256(("fileshare-attempt|" + (identifier or "").strip().lower()).encode("utf-8")).hexdigest()[:32]


def _settings(db) -> dict:
    def num(key, default):
        try:
            return int(db.get_app_setting(key, str(default)))
        except Exception:
            return default
    return {
        "threshold": max(3, num("lockout_threshold", DEFAULT_THRESHOLD)),
        "lockout_seconds": max(30, num("lockout_seconds", DEFAULT_LOCKOUT_SECONDS)),
        "max_lockout_seconds": max(60, num("lockout_max_seconds", MAX_LOCKOUT_SECONDS)),
    }


def progressive_delay(failed_attempts: int) -> float:
    """Delay applied after the Nth consecutive failure (bounded)."""
    if failed_attempts <= 1:
        return 0.0
    return min(AUTH_DELAY_CAP, 0.2 * (2 ** (failed_attempts - 2)))


def check_account(user: dict | None, db=None) -> dict:
    """Return {'allowed', 'retry_after_seconds', 'message', 'delay'} for an existing account."""
    db = db or get_db()
    if not user:
        return {"allowed": True, "retry_after_seconds": 0, "message": "", "delay": 0.0, "locked": False}
    locked_until = _parse(user.get("locked_until"))
    now = _now()
    if locked_until and locked_until > now:
        remaining = int((locked_until - now).total_seconds())
        return {
            "allowed": False, "retry_after_seconds": max(1, remaining), "locked": True, "delay": 0.0,
            "message": f"Too many failed attempts. Try again in {max(1, (remaining + 59) // 60)} minute(s).",
        }
    if locked_until and locked_until <= now:
        # Temporary lockout expired: allow a fresh attempt window, keep lockout_count for escalation.
        db.execute("UPDATE users SET locked_until='', failed_attempts=0 WHERE id=?", (user["id"],))
        user = dict(user)
        user["failed_attempts"] = 0
        user["locked_until"] = ""
    delay = progressive_delay(int(user.get("failed_attempts") or 0) + 1)
    return {"allowed": True, "retry_after_seconds": 0, "message": "", "delay": delay, "locked": False, "user": user}


def apply_delay(seconds: float) -> None:
    if seconds and seconds > 0:
        time.sleep(min(seconds, AUTH_DELAY_CAP))


def record_attempt(identifier: str, user_id: int | None, *, success: bool, reason: str,
                   event: str = "login", db=None) -> int:
    db = db or get_db()
    return db.execute(
        "INSERT INTO login_attempts(identifier,user_id,success,reason,event,created_at) VALUES(?,?,?,?,?,?)",
        (identifier_digest(identifier), user_id, 1 if success else 0, reason[:120], event, _fmt(_now())),
    )


def record_success(user: dict, *, db=None) -> None:
    db = db or get_db()
    db.execute(
        "UPDATE users SET failed_attempts=0, locked_until='', lockout_count=0, last_login_at=?, updated_at=? WHERE id=?",
        (_fmt(_now()), _fmt(_now()), user["id"]),
    )
    record_attempt(user.get("email") or user.get("username") or "", user["id"], success=True, reason="ok",
                   event="login", db=db)


def record_failure(identifier: str, user: dict | None, *, reason: str = "bad_password",
                   event: str = "login", db=None) -> dict:
    """Record a failed credential attempt. Returns lockout information."""
    db = db or get_db()
    now = _now()
    info = {"locked": False, "locked_until": "", "failed_attempts": 0, "retry_after_seconds": 0, "delay": 0.0}
    if user:
        cfg = _settings(db)
        attempts = int(user.get("failed_attempts") or 0) + 1
        lock_count = int(user.get("lockout_count") or 0)
        locked_until = ""
        if attempts >= cfg["threshold"]:
            lock_count += 1
            seconds = min(cfg["max_lockout_seconds"], cfg["lockout_seconds"] * (2 ** max(0, lock_count - 1)))
            locked_until = _fmt(now + _dt.timedelta(seconds=seconds))
            info.update(locked=True, locked_until=locked_until, retry_after_seconds=seconds,
                        failed_attempts=attempts, delay=0.0)
        else:
            info.update(failed_attempts=attempts, delay=progressive_delay(attempts))
        db.execute(
            "UPDATE users SET failed_attempts=?, locked_until=?, lockout_count=?, updated_at=? WHERE id=?",
            (attempts if not locked_until else attempts, locked_until, lock_count, _fmt(now), user["id"]),
        )
        info["failed_attempts"] = attempts
    record_attempt(identifier, user["id"] if user else None, success=False, reason=reason, event=event, db=db)
    return info


def dummy_verify(password: str) -> None:
    """Burn comparable CPU time for unknown identifiers without revealing account existence."""
    try:
        verify_password(password or "", _DUMMY_SALT, _DUMMY_HASH)
    except Exception:
        pass


def registration_allowed(computer_name: str, db=None) -> tuple[bool, str]:
    """Limit automated registration attempts from one workstation name."""
    db = db or get_db()
    key = identifier_digest("register|" + (computer_name or ""))
    since = _fmt(_now() - _dt.timedelta(minutes=REGISTRATION_WINDOW_MINUTES))
    rows = db.query(
        "SELECT id FROM login_attempts WHERE identifier=? AND event='register' AND created_at>=?", (key, since))
    if len(rows) >= REGISTRATION_LIMIT:
        return False, "Too many registration attempts from this workstation. Try again later."
    return True, ""


def record_registration_attempt(computer_name: str, user_id: int | None, *, success: bool,
                                reason: str, db=None) -> None:
    db = db or get_db()
    db.execute(
        "INSERT INTO login_attempts(identifier,user_id,success,reason,event,created_at) VALUES(?,?,?,?,?,?)",
        (identifier_digest("register|" + (computer_name or "")), user_id, 1 if success else 0,
         reason[:120], "register", _fmt(_now())),
    )


def recent_failures(limit: int = 20, db=None) -> list[dict]:
    db = db or get_db()
    return db.query(
        "SELECT * FROM login_attempts WHERE success=0 ORDER BY id DESC LIMIT ?", (int(limit),))
