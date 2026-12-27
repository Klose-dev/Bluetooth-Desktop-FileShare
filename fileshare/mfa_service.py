"""TOTP multi-factor authentication (RFC 6238 via pyotp) with DPAPI-protected secrets."""
from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import secrets
import time

import pyotp

from .db import get_db
from .security.crypto import b64d, b64e, dpapi_protect, dpapi_unprotect
from .security.passwords import generate_recovery_code

TOTP_ISSUER = "Bluetooth Desktop FileShare"
TOTP_STEP_SECONDS = 30
RECOVERY_CODE_COUNT = 8
MFA_LOCKOUT_THRESHOLD = 5
MFA_LOCKOUT_SECONDS = 300
_FMT = "%Y-%m-%d %H:%M:%S"


def _now() -> _dt.datetime:
    return _dt.datetime.now()


def _fmt(dt: _dt.datetime) -> str:
    return dt.strftime(_FMT)


def _parse(value: str | None) -> _dt.datetime | None:
    try:
        return _dt.datetime.strptime(value or "", _FMT)
    except Exception:
        return None


def _audit(db, actor: str, action: str, detail: str, severity: str = "Info",
           actor_user_id: int | None = None, outcome: str = "Success") -> None:
    try:
        from . import audit_service
        audit_service.record(db, actor, action, detail, "Authentication", severity,
                             actor_user_id=actor_user_id, outcome=outcome)
    except Exception:
        pass


def status(user_id: int, db=None) -> dict:
    db = db or get_db()
    row = db.one("SELECT enabled, enrolled_at FROM mfa_credentials WHERE user_id=?", (int(user_id),))
    return {"enabled": bool(row and row.get("enabled")), "enrolled_at": row.get("enrolled_at", "") if row else ""}


def mfa_required_for(user: dict | None) -> bool:
    """MFA is mandatory for the Primary Administrator and optional for regular users."""
    return bool(user and user.get("role") == "Administrator")


def _load(db, user_id: int) -> dict | None:
    return db.one("SELECT * FROM mfa_credentials WHERE user_id=?", (int(user_id),))


def _secret(row: dict) -> str:
    try:
        return dpapi_unprotect(bytes(row["secret_enc"])).decode("ascii")
    except Exception:
        return ""


def _lock_remaining(row: dict) -> int:
    until = _parse(row.get("locked_until"))
    if until and until > _now():
        return max(1, int((until - _now()).total_seconds()))
    return 0


def begin_enrollment(user_id: int, account_label: str = "", db=None) -> dict:
    """Generate a new TOTP secret (DPAPI encrypted) awaiting confirmation."""
    db = db or get_db()
    secret = pyotp.random_base32(length=32)
    blob = dpapi_protect(secret.encode("ascii"), "FileShare TOTP secret")
    db.execute(
        "INSERT INTO mfa_credentials(user_id,secret_enc,enabled,enrolled_at,last_used_step,failed_attempts,locked_until)"
        " VALUES(?,?,0,'',0,0,'') ON CONFLICT(user_id) DO UPDATE SET secret_enc=excluded.secret_enc, enabled=0,"
        " enrolled_at='', last_used_step=0, failed_attempts=0, locked_until=''",
        (int(user_id), blob),
    )
    label = (account_label or f"user-{user_id}").strip()
    uri = pyotp.TOTP(secret).provisioning_uri(name=label, issuer_name=TOTP_ISSUER)
    return {"secret": secret, "otpauth_uri": uri}


def _match_step(secret: str, code: str, now: float | None = None) -> int | None:
    code = "".join(str(code or "").split()).replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return None
    totp = pyotp.TOTP(secret)
    current = int((now if now is not None else time.time()) // TOTP_STEP_SECONDS)
    for step in (current - 1, current, current + 1):
        expected = totp.at(step * TOTP_STEP_SECONDS)
        if hmac.compare_digest(expected, code):
            return step
    return None


def _register_failure(db, user_id: int, actor: str, reason: str) -> tuple[bool, str]:
    """Track failed MFA attempts and lock verification temporarily after repeated failures."""
    row = _load(db, user_id)
    if not row:
        return False, "Invalid verification code."
    attempts = int(row.get("failed_attempts") or 0) + 1
    locked_until = ""
    if attempts >= MFA_LOCKOUT_THRESHOLD:
        locked_until = _fmt(_now() + _dt.timedelta(seconds=MFA_LOCKOUT_SECONDS))
        attempts = 0
    db.execute("UPDATE mfa_credentials SET failed_attempts=?, locked_until=? WHERE user_id=?",
               (attempts, locked_until, int(user_id)))
    db.execute(
        "INSERT INTO login_attempts(identifier,user_id,success,reason,event,created_at) VALUES(?,?,0,?,'mfa',?)",
        (hashlib.sha256(f"mfa|{user_id}".encode()).hexdigest()[:32], int(user_id), reason[:120], _fmt(_now())),
    )
    _audit(db, actor, "MFA verification failed", reason, "Warning", actor_user_id=user_id, outcome="Failure")
    if locked_until:
        return False, "Too many verification attempts. Try again in 5 minute(s)."
    return False, "Invalid verification code."


def confirm_enrollment(user_id: int, code: str, account_label: str = "", db=None) -> tuple[bool, str, list[str] | None]:
    """Verify the first TOTP code, enable MFA and return one-time recovery codes."""
    db = db or get_db()
    row = _load(db, user_id)
    if not row or not row.get("secret_enc"):
        return False, "Start MFA enrollment first.", None
    if row.get("enabled"):
        return False, "MFA is already enabled for this account.", None
    actor = account_label or f"user-{user_id}"
    remaining = _lock_remaining(row)
    if remaining:
        return False, f"Too many verification attempts. Try again in {max(1, (remaining + 59) // 60)} minute(s).", None
    secret = _secret(row)
    step = _match_step(secret, code)
    if step is None:
        ok, msg = _register_failure(db, user_id, actor, "enrollment_code_rejected")
        return False, msg, None
    now = _fmt(_now())
    db.execute(
        "UPDATE mfa_credentials SET enabled=1, enrolled_at=?, last_used_step=?, failed_attempts=0, locked_until='' WHERE user_id=?",
        (now, step, int(user_id)),
    )
    codes = _issue_recovery_codes(db, user_id)
    _audit(db, actor, "MFA enrolled", "TOTP authenticator enrolled; recovery codes issued.", "Info",
           actor_user_id=user_id, outcome="Success")
    return True, "MFA enabled. Store the recovery codes securely; they are shown only once.", codes


def _issue_recovery_codes(db, user_id: int) -> list[str]:
    db.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (int(user_id),))
    codes: list[str] = []
    now = _fmt(_now())
    for _ in range(RECOVERY_CODE_COUNT):
        code = generate_recovery_code()
        salt = secrets.token_hex(16)
        normalized = code.replace("-", "").upper()
        digest = hashlib.sha256((salt + "|" + normalized).encode("utf-8")).hexdigest()
        db.execute(
            "INSERT INTO mfa_recovery_codes(user_id,code_hash,salt,used_at,created_at) VALUES(?,?,?,'',?)",
            (int(user_id), digest, salt, now),
        )
        codes.append(code)
    return codes


def verify_code(user_id: int, code: str, *, consume: bool = True, account_label: str = "",
                db=None) -> tuple[bool, str]:
    """Verify a TOTP code with lockout and one-time-step replay protection."""
    db = db or get_db()
    row = _load(db, user_id)
    if not row or not row.get("enabled") or not row.get("secret_enc"):
        return False, "MFA is not enabled for this account."
    remaining = _lock_remaining(row)
    if remaining:
        return False, f"Too many verification attempts. Try again in {max(1, (remaining + 59) // 60)} minute(s)."
    secret = _secret(row)
    step = _match_step(secret, code)
    actor = account_label or f"user-{user_id}"
    if step is None:
        return _register_failure(db, user_id, actor, "totp_code_rejected")
    if consume and step <= int(row.get("last_used_step") or 0):
        _audit(db, actor, "MFA replay rejected", "A previously used TOTP code was presented again.", "Warning",
               actor_user_id=user_id, outcome="Blocked")
        return False, "That verification code was already used. Wait for the next code."
    if consume:
        db.execute("UPDATE mfa_credentials SET last_used_step=?, failed_attempts=0, locked_until='' WHERE user_id=?",
                   (step, int(user_id)))
    else:
        db.execute("UPDATE mfa_credentials SET failed_attempts=0, locked_until='' WHERE user_id=?", (int(user_id),))
    db.execute("UPDATE login_attempts SET success=1 WHERE id=(SELECT MAX(id) FROM login_attempts WHERE user_id=? AND event='mfa')",
               (int(user_id),))
    _audit(db, actor, "MFA verified", "TOTP verification succeeded.", "Info", actor_user_id=user_id, outcome="Success")
    return True, "Verified."


def verify_recovery_code(user_id: int, code: str, db=None) -> tuple[bool, str]:
    """Verify and consume a single-use recovery code."""
    db = db or get_db()
    row = _load(db, user_id)
    if not row or not row.get("enabled") or not row.get("secret_enc"):
        return False, "MFA is not enabled for this account."
    remaining = _lock_remaining(row)
    if remaining:
        return False, f"Too many verification attempts. Try again in {max(1, (remaining + 59) // 60)} minute(s)."
    normalized = "".join(ch for ch in str(code or "").upper() if ch.isalnum())
    if len(normalized) < 8:
        return _register_failure(db, user_id, f"user-{user_id}", "recovery_code_rejected")
    rows = db.query("SELECT * FROM mfa_recovery_codes WHERE user_id=? AND used_at=''", (int(user_id),))
    for row in rows:
        digest = hashlib.sha256((row["salt"] + "|" + normalized).encode("utf-8")).hexdigest()
        if hmac.compare_digest(digest, row["code_hash"]):
            cur = db.execute("UPDATE mfa_recovery_codes SET used_at=? WHERE id=? AND used_at=''",
                             (_fmt(_now()), row["id"]))
            # Guard against a concurrent double-use; verify the row is now marked used.
            check = db.one("SELECT used_at FROM mfa_recovery_codes WHERE id=?", (row["id"],))
            if not check or not check.get("used_at"):
                return False, "Recovery code could not be consumed."
            db.execute("UPDATE mfa_credentials SET failed_attempts=0, locked_until='' WHERE user_id=?", (int(user_id),))
            _audit(db, f"user-{user_id}", "MFA recovery code used", "A single-use recovery code was consumed.",
                   "Warning", actor_user_id=user_id, outcome="Success")
            return True, "Recovery code accepted."
    return _register_failure(db, user_id, f"user-{user_id}", "recovery_code_rejected")


def has_active_mfa(user_id: int, db=None) -> bool:
    return bool(status(user_id, db)["enabled"])


def disable_mfa(user_id: int, *, actor: str = "System", reason: str = "", db=None) -> None:
    """Remove MFA credentials. Only called from an approved MFA Reset workflow or tests."""
    db = db or get_db()
    db.execute("DELETE FROM mfa_credentials WHERE user_id=?", (int(user_id),))
    db.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (int(user_id),))
    _audit(db, actor, "MFA reset", reason or "MFA credentials were reset by an approved administrative action.",
           "Critical", actor_user_id=user_id, outcome="Success")
