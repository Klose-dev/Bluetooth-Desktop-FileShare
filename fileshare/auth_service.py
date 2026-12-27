"""Authentication orchestration: Argon2id verification, lockouts, mandatory admin MFA, sessions.

Public results are dictionaries with a ``status`` key:
  ``ok``                  signed in; ``user`` and ``session_token`` are present
  ``mfa_required``        password accepted; ``challenge_id`` must be passed to verify_mfa
  ``enrollment_required`` administrator without MFA; ``setup_token``/``secret``/``otpauth_uri``
                          are used to enrol an authenticator app via complete_enrollment
  ``error``               generic failure message (``message``)
"""
from __future__ import annotations

import datetime as _dt
import secrets
import threading
import time

from . import audit_service, login_protection_service, mfa_service, session_manager
from .db import get_db
from .security import hash_password, needs_rehash, verify_password

MFA_CHALLENGE_TTL_SECONDS = 300
MAX_MFA_CHALLENGE_ATTEMPTS = 5
_challenges: dict[str, dict] = {}
_challenge_lock = threading.Lock()


# ------------------------------------------------------------- helpers
def find_user_by_identifier(db, identifier: str) -> dict | None:
    ident = (identifier or "").strip().lower()
    if not ident:
        return None
    return db.one(
        "SELECT * FROM users WHERE lower(email)=? OR lower(username)=? ORDER BY id LIMIT 1",
        (ident, ident),
    )


def user_by_id(db, user_id: int) -> dict | None:
    return db.one("SELECT * FROM users WHERE id=?", (int(user_id),))


def _public_user(user: dict | None) -> dict | None:
    if not user:
        return None
    # Never return credential material through authentication results.
    return {k: v for k, v in user.items() if k not in ("password_hash", "salt", "locked_until", "failed_attempts")}


def _purge_challenges() -> None:
    now = time.time()
    for token in [t for t, c in _challenges.items() if c["expires"] <= now or c["attempts"] >= MAX_MFA_CHALLENGE_ATTEMPTS]:
        _challenges.pop(token, None)


def _new_challenge(kind: str, user_id: int, identifier: str) -> str:
    token = secrets.token_urlsafe(24)
    with _challenge_lock:
        _purge_challenges()
        _challenges[token] = {
            "kind": kind, "user_id": int(user_id), "identifier": identifier,
            "expires": time.time() + MFA_CHALLENGE_TTL_SECONDS, "attempts": 0,
        }
    return token


def _get_challenge(token: str, kind: str) -> dict | None:
    if not token:
        return None
    with _challenge_lock:
        _purge_challenges()
        ch = _challenges.get(token)
        if not ch or ch["kind"] != kind:
            return None
        return ch


def _drop_challenge(token: str) -> None:
    with _challenge_lock:
        _challenges.pop(token, None)


def _error(message: str, **extra) -> dict:
    return {"status": "error", "message": message, "user": None, "session_token": "", **extra}


def _audit_failure(db, user: dict | None, detail: str, severity: str = "Warning") -> None:
    audit_service.record(
        db, "Authentication Service", "Sign-in failed", detail, "Authentication", severity,
        actor_user_id=user.get("id") if user else None, outcome="Failure",
    )


def _locked_message(seconds: int) -> str:
    minutes = max(1, (int(seconds) + 59) // 60)
    return f"Too many failed attempts. Try again in {minutes} minute(s)."


def _finish_login(db, user: dict, identifier: str, *, elevated: bool, detail: str) -> dict:
    fresh = user_by_id(db, user["id"]) or user
    token = session_manager.create_session(
        fresh["id"], elevated=elevated, device_id=db.get_app_setting("device_id", ""), db=db)
    login_protection_service.record_success(fresh, db=db)
    audit_service.record(
        db, fresh.get("name") or fresh.get("email") or "User", "Signed in", detail,
        "Authentication", "Success", actor_user_id=fresh["id"], outcome="Success",
    )
    return {
        "status": "ok", "message": "Signed in.", "user": _public_user(fresh) or fresh,
        "session_token": token, "mfa_required": False,
    }


# ---------------------------------------------------------- first factor
def begin_login(identifier: str, password: str, db=None) -> dict:
    db = db or get_db()
    ident = (identifier or "").strip()
    if not ident or not password:
        return _error("Please enter your username or email address and password.")

    user = find_user_by_identifier(db, ident)
    if not user:
        # Equalise timing for unknown identifiers and never reveal account existence.
        login_protection_service.dummy_verify(password)
        login_protection_service.record_failure(ident, None, reason="unknown_identifier", db=db)
        _audit_failure(db, None, "Invalid credentials presented.")
        return _error("Invalid username or password.")

    gate = login_protection_service.check_account(user, db=db)
    if not gate["allowed"]:
        _audit_failure(db, user, "Sign-in blocked while the account was temporarily locked out.")
        return _error(gate["message"], locked=True, retry_after=gate["retry_after_seconds"])
    user = gate.get("user") or user

    valid = False
    try:
        valid = verify_password(password, user.get("salt") or "", user.get("password_hash") or "")
    except Exception:
        valid = False

    if not valid:
        info = login_protection_service.record_failure(ident, user, reason="bad_password", db=db)
        _audit_failure(db, user, "Invalid credentials presented.")
        if info.get("locked"):
            return _error(_locked_message(info["retry_after_seconds"]), locked=True,
                          retry_after=info["retry_after_seconds"])
        return _error("Invalid username or password.")

    # Transparent hash upgrade (legacy PBKDF2 -> Argon2id, or outdated parameters).
    if needs_rehash(user.get("salt") or "", user.get("password_hash") or ""):
        new_salt, new_digest = hash_password(password)
        db.execute("UPDATE users SET password_hash=?, salt=? WHERE id=?", (new_digest, new_salt, user["id"]))
        user["password_hash"], user["salt"] = new_digest, new_salt

    status = user.get("status") or ""
    if status != "Active":
        audit_service.record(
            db, "Authentication Service", "Sign-in denied",
            f"Credentials were valid but the account status is {status}.", "Authentication", "Warning",
            actor_user_id=user["id"], outcome="Denied",
        )
        if status == "Pending":
            return _error("Your account is pending Primary Administrator approval. Try again after it is approved.")
        if status == "Rejected":
            return _error("This registration was rejected. Contact a network administrator.")
        if status == "Suspended":
            return _error("This account is suspended. Contact a network administrator.")
        return _error(f"This account is not active (status: {status}).")

    mfa_enabled = mfa_service.status(user["id"], db=db)["enabled"]
    if not mfa_enabled:
        if user.get("role") == "Administrator":
            # Mandatory MFA: administrators must enrol before any session is issued.
            enrollment = mfa_service.begin_enrollment(
                user["id"], user.get("email") or user.get("username") or "", db=db)
            token = _new_challenge("enrollment", user["id"], ident)
            audit_service.record(
                db, user.get("name") or "Administrator", "MFA enrollment started",
                "Administrator sign-in requires authenticator enrolment.", "Authentication", "Info",
                actor_user_id=user["id"], outcome="Pending",
            )
            return {
                "status": "enrollment_required", "message": "Multi-factor authentication is mandatory for administrators. Enrol an authenticator app to continue.",
                "user": _public_user(user), "setup_token": token,
                "secret": enrollment["secret"], "otpauth_uri": enrollment["otpauth_uri"],
            }
        return _finish_login(db, user, ident, elevated=False, detail="Desktop session started.")

    token = _new_challenge("mfa", user["id"], ident)
    return {
        "status": "mfa_required", "message": "Enter the 6-digit code from your authenticator app, or a recovery code.",
        "user": _public_user(user), "challenge_id": token,
    }


# ------------------------------------------------------------ second factor
def _verify_second_factor(db, user: dict, code: str) -> tuple[bool, str]:
    raw = str(code or "").strip()
    compact = "".join(raw.split())
    if compact.isdigit() and len(compact) == 6:
        return mfa_service.verify_code(
            user["id"], compact, consume=True, account_label=user.get("email") or "", db=db)
    return mfa_service.verify_recovery_code(user["id"], raw, db=db)


def verify_mfa(challenge_id: str, code: str, db=None) -> dict:
    db = db or get_db()
    ch = _get_challenge(challenge_id, "mfa")
    if not ch:
        return _error("Verification session expired. Sign in again.")
    user = user_by_id(db, ch["user_id"])
    if not user or user.get("status") != "Active":
        _drop_challenge(challenge_id)
        return _error("This account is not active.")
    ok, msg = _verify_second_factor(db, user, code)
    if not ok:
        with _challenge_lock:
            ch["attempts"] += 1
            attempts = ch["attempts"]
        login_protection_service.record_attempt(
            ch["identifier"], user["id"], success=False, reason="mfa_failed", event="mfa", db=db)
        if attempts >= MAX_MFA_CHALLENGE_ATTEMPTS:
            _drop_challenge(challenge_id)
            return _error("Too many verification attempts. Sign in again.")
        return _error("Invalid verification code.")
    _drop_challenge(challenge_id)
    result = _finish_login(db, user, ch["identifier"], elevated=True,
                           detail="Password and multi-factor authentication verified.")
    return result


def complete_enrollment(setup_token: str, code: str, db=None) -> dict:
    db = db or get_db()
    ch = _get_challenge(setup_token, "enrollment")
    if not ch:
        return _error("Enrolment session expired. Sign in again.")
    user = user_by_id(db, ch["user_id"])
    if not user or user.get("status") != "Active":
        _drop_challenge(setup_token)
        return _error("This account is not active.")
    ok, msg, codes = mfa_service.confirm_enrollment(
        user["id"], code, account_label=user.get("email") or "", db=db)
    if not ok:
        with _challenge_lock:
            ch["attempts"] += 1
            attempts = ch["attempts"]
        if attempts >= MAX_MFA_CHALLENGE_ATTEMPTS:
            _drop_challenge(setup_token)
        return _error(msg or "Invalid verification code.")
    _drop_challenge(setup_token)
    result = _finish_login(db, user, ch["identifier"], elevated=True,
                           detail="Administrator enrolled in TOTP multi-factor authentication.")
    result["recovery_codes"] = codes or []
    result["message"] = "Multi-factor authentication enrolled."
    return result


# ------------------------------------------------------------- re-auth
def reauthenticate(session_token: str, code: str, db=None) -> tuple[bool, str]:
    """Confirm the signed-in user's identity again before a sensitive action."""
    db = db or get_db()
    row = session_manager.validate_session(session_token, touch=False, db=db)
    if not row or not row.get("user"):
        return False, "Your session is invalid, expired or revoked. Please sign in again."
    user = row["user"]
    enabled = mfa_service.status(user["id"], db=db)["enabled"]
    if enabled:
        ok, msg = _verify_second_factor(db, user, code)
    else:
        try:
            ok = verify_password(str(code or ""), user.get("salt") or "", user.get("password_hash") or "")
        except Exception:
            ok = False
        msg = "Invalid credentials."
    if not ok:
        audit_service.record(
            db, user.get("name") or "User", "Re-authentication failed", "A sensitive action was not confirmed.",
            "Authentication", "Warning", actor_user_id=user["id"], outcome="Failure",
        )
        return False, msg if "Too many" in str(msg) else "Re-authentication failed. Check your code and try again."
    session_manager.mark_elevated(session_token, db=db)
    audit_service.record(
        db, user.get("name") or "User", "Re-authentication succeeded",
        "Identity re-confirmed for a sensitive administrator action.", "Authentication", "Info",
        actor_user_id=user["id"], outcome="Success",
    )
    return True, "Identity confirmed."


def needs_reauth(session_token: str, db=None) -> bool:
    db = db or get_db()
    row = session_manager.validate_session(session_token, touch=False, db=db)
    return not (row and session_manager.is_elevated(row, row["user_id"]))


def validate_session(session_token: str, *, touch: bool = True, db=None) -> dict | None:
    db = db or get_db()
    return session_manager.validate_session(session_token, touch=touch, db=db)


def touch_session(session_token: str, db=None) -> bool:
    db = db or get_db()
    row = session_manager.validate_session(session_token, touch=True, db=db)
    return bool(row)


def logout(session_token: str, user: dict | None = None, db=None) -> bool:
    db = db or get_db()
    if not session_token:
        return False
    row = session_manager.validate_session(session_token, touch=False, db=db)
    revoked = session_manager.revoke_session(session_token, db=db)
    if row:
        uid = row["user_id"]
        actor = (user or {}).get("name") or row["user"].get("name") or "User"
        audit_service.record(
            db, actor, "Signed out", "Desktop session ended and the session token was revoked.",
            "Authentication", "Info", actor_user_id=uid, outcome="Success",
        )
    return revoked
