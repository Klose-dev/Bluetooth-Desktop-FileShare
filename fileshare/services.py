
"""Application services: authentication, approvals, notifications, audit trail."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .config import computer_name
from .db import get_db, now_str, parse_time
from . import (approval_service, audit_service, auth_service, authorization_service,
               device_identity, login_protection_service, mfa_service, session_manager)
from .security import hash_password, password_policy_errors, verify_password


DEFAULT_USER_SETTINGS = {
    "theme": "light_navy",
    "language": "en_US",
    "inactivity_lock": "15",
    "launch_at_signin": "0",
    "notify_file_requests": "1",
    "notify_transfer_completion": "1",
    "notify_new_messages": "1",
    "notify_disconnection": "1",
    "lock_on_sleep": "1",
    "hide_message_previews": "0",
    "bluetooth_online": "1",
    "authorized_discovery_only": "1",
    "confirm_incoming": "1",
    "download_folder": str(Path.home() / "Downloads"),
    "conflict_behavior": "keep_both",
}

PENDING_STATUSES = approval_service.PENDING_STATUSES


# ---------------------------------------------------------------------------
# Database compatibility and migration
# ---------------------------------------------------------------------------

def _columns(table: str) -> set[str]:
    """Return a table's columns and migrate older database schemas safely."""

    allowed_tables = {
        "users",
        "devices",
        "approvals",
        "messages",
        "notifications",
        "audit_logs",
        "inspections",
    }

    if table not in allowed_tables:
        raise ValueError(f"Unsupported database table: {table}")

    db = get_db()
    rows = db.query(f"PRAGMA table_info({table})")
    columns = {row["name"] for row in rows if row.get("name")}

    if table == "users" and "username" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN username TEXT")
        columns.add("username")

    return columns


def _insert_available(table: str, values: dict) -> int:
    """Insert only fields that exist in the current database schema."""

    columns = _columns(table)
    selected = {
        key: value
        for key, value in values.items()
        if key in columns
    }

    if not selected:
        raise RuntimeError(f"No compatible columns available for {table}.")

    names = list(selected)
    placeholders = ", ".join("?" for _ in names)
    column_sql = ", ".join(names)

    sql = (
        f"INSERT INTO {table} ({column_sql}) "
        f"VALUES ({placeholders})"
    )

    return get_db().execute(sql, tuple(selected[name] for name in names))


def _safe_int(value, default=0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_payload(value) -> dict:
    if isinstance(value, dict):
        return value

    try:
        result = json.loads(value or "{}")
        return result if isinstance(result, dict) else {}
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------

def initials(name: str) -> str:
    parts = [
        part
        for part in re.split(r"\s+", (name or "").strip())
        if part
    ]

    if not parts:
        return "?"

    if len(parts) == 1:
        return parts[0][:2].upper()

    return (parts[0][0] + parts[-1][0]).upper()


def user_code(user_id: int) -> str:
    return f"USR-{1000 + int(user_id)}"


def approval_code(appr_id: int, created_at: str = "") -> str:
    year = parse_time(created_at).year if created_at else 2026
    return f"APR-{year}-{int(appr_id):03d}"


def audit_code(log_id: int) -> str:
    return f"AUD-{9000 + int(log_id)}"


def fmt_size(num: int | float) -> str:
    try:
        num = float(num)
    except (TypeError, ValueError):
        return "0 B"

    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num) < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(num)} B"
            return f"{num:.1f} {unit}"

        num /= 1024

    return f"{num:.1f} TB"


def fmt_datetime(value: str) -> str:
    if not value:
        return "—"

    return (
        parse_time(value)
        .strftime("%b %d, %Y · %I:%M %p")
        .replace(" 0", " ")
    )


def fmt_short_time(value: str) -> str:
    if not value:
        return ""

    dt = parse_time(value)
    now = parse_time(now_str())

    if dt.date() == now.date():
        return dt.strftime("%I:%M %p").lstrip("0")

    delta = now - dt

    if delta.days == 1:
        return "Yesterday"

    if 0 < delta.days < 7:
        return f"{delta.days}d ago"

    return dt.strftime("%b %d")


def time_ago(value: str) -> str:
    if not value:
        return ""

    dt = parse_time(value)
    diff = parse_time(now_str()) - dt
    seconds = max(0, int(diff.total_seconds()))

    if seconds < 60:
        return "just now"

    if seconds < 3600:
        return f"{seconds // 60} min ago"

    if seconds < 86400:
        return f"{seconds // 3600} hr ago"

    days = seconds // 86400

    if days == 1:
        return "Yesterday"

    return f"{days} days ago"


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def user_setting(
    user_id: int,
    key: str,
    default: str | None = None,
) -> str:
    fallback = (
        DEFAULT_USER_SETTINGS.get(key, "")
        if default is None
        else default
    )

    return get_db().get_user_setting(user_id, key, fallback)


def set_user_setting(user_id: int, key: str, value) -> None:
    get_db().set_user_setting(user_id, key, value)


def safe_mode_active() -> bool:
    return get_db().get_app_setting("safe_mode", "0") == "1"


def local_device_name() -> str:
    return get_db().get_app_setting(
        "computer_name",
        computer_name(),
    )


def local_device_id() -> str:
    return get_db().get_app_setting("device_id", "BT-LOCAL")


# ---------------------------------------------------------------------------
# Audit and notifications
# ---------------------------------------------------------------------------

def audit(
    actor: str,
    action: str,
    detail: str = "",
    category: str = "System",
    severity: str = "Info",
    *,
    actor_user_id: int | None = None,
    outcome: str = "",
    event_type: str = "",
) -> int:
    """Append a tamper-evident, hash-chained audit record.

    Callers must never pass passwords, MFA codes, keys, tokens or private
    message bodies in ``detail``.
    """
    return audit_service.record(
        get_db(), actor or "System", action, detail, category, severity,
        actor_user_id=actor_user_id, outcome=outcome, event_type=event_type,
    )


def notify(
    user_id: int | None,
    category: str,
    title: str,
    body: str = "",
) -> None:
    if not user_id:
        return

    get_db().execute(
        """
        INSERT INTO notifications
        (user_id, category, title, body, read, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (int(user_id), category, title, body, 0, now_str()),
    )


def notify_admins(
    category: str,
    title: str,
    body: str = "",
) -> None:
    admins = get_db().query(
        """
        SELECT id
        FROM users
        WHERE role = 'Administrator'
        AND status = 'Active'
        """
    )

    for admin in admins:
        notify(admin["id"], category, title, body)


def unread_notifications(user_id: int) -> int:
    return int(
        get_db().scalar(
            """
            SELECT COUNT(*)
            FROM notifications
            WHERE user_id = ? AND read = 0
            """,
            (user_id,),
            0,
        )
    )


def unread_messages(user_id: int) -> int:
    return int(
        get_db().scalar(
            """
            SELECT COUNT(*)
            FROM messages
            WHERE user_id = ?
            AND direction = 'in'
            AND read = 0
            """,
            (user_id,),
            0,
        )
    )


def pending_approval_count() -> int:
    return int(
        get_db().scalar(
            """
            SELECT COUNT(*)
            FROM approvals
            WHERE status = 'Pending First Approval'
            """,
            (),
            0,
        )
    )


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def find_user(identifier: str) -> dict | None:
    """Find an account by email or username (case-insensitive)."""
    return auth_service.find_user_by_identifier(get_db(), identifier)


def authenticate(identifier: str, password: str) -> tuple[dict | None, str]:
    """Legacy credential-check helper (no session token is issued).

    The login UI uses ``auth_service.begin_login`` / ``verify_mfa`` /
    ``complete_enrollment`` directly so it can handle MFA and receive a
    server-side session token. This helper remains for simple callers/tests:
    it returns ``(user, "")`` only when a single password factor is sufficient
    to sign in. Accounts that require MFA return ``(None, explanation)``.
    """
    result = auth_service.begin_login(identifier, password)
    status = result.get("status")
    if status == "ok":
        session_manager.revoke_session(result.get("session_token", ""))
        return result.get("user"), ""
    if status == "mfa_required":
        return None, "Multi-factor authentication is required. Enter your authenticator code to finish signing in."
    if status == "enrollment_required":
        return None, "Multi-factor authentication enrollment is required for this account."
    return None, result.get("message") or "Sign-in failed."


def change_password(
    user_id: int,
    current: str,
    new: str,
    *,
    session_token: str | None = None,
) -> tuple[bool, str]:
    """Change the signed-in account's password after re-checking every rule."""
    db = get_db()
    try:
        user, _session = authorization_service.require_local_user_session(db, user_id, session_token)
    except authorization_service.AuthorizationError as exc:
        return False, str(exc)

    if not isinstance(new, str) or not new:
        return False, "Enter a new password."

    def reject(detail: str) -> tuple[bool, str]:
        audit_service.record(db, user.get("name") or "User", "Password change rejected", detail,
                            "Authentication", "Warning", actor_user_id=user["id"], outcome="Denied")
        return False, detail

    if not verify_password(current or "", user.get("salt") or "", user.get("password_hash") or ""):
        return reject("The current password is incorrect.")
    policy = password_policy_errors(new, user.get("name"), user.get("username"), user.get("email"))
    if policy:
        return reject(" ".join(policy))
    if verify_password(new, user.get("salt") or "", user.get("password_hash") or ""):
        return reject("The new password must be different from the current password.")

    salt, digest = hash_password(new)
    db.execute(
        "UPDATE users SET password_hash=?, salt=?, updated_at=? WHERE id=?",
        (digest, salt, now_str(), user["id"]),
    )
    revoked = session_manager.revoke_all_for_user(user["id"], keep_token=session_token, db=db)
    audit_service.record(
        db, user.get("name") or user.get("email") or "User", "Password changed",
        f"Account password updated; {revoked} other session(s) revoked.", "Authentication", "Success",
        actor_user_id=user["id"], outcome="Success",
    )
    return True, "Password updated. Other sessions were signed out."


def register_user(
    name: str,
    username: str,
    email: str,
    password: str,
    comp_name: str,
) -> tuple[bool, str, int | None]:
    """Backend-validated, throttled self-service registration (always Pending)."""
    db = get_db()
    name = " ".join((name or "").split())[:120]
    username = (username or "").strip().lower()
    email = (email or "").strip().lower()
    comp_name = (comp_name or "").strip()[:64]

    def fail(message: str, reason: str) -> tuple[bool, str, int | None]:
        if comp_name:
            login_protection_service.record_registration_attempt(comp_name, None, success=False, reason=reason, db=db)
        return False, message, None

    if not name or len(name) < 2:
        return False, "Please enter your full name.", None
    if not comp_name:
        return False, "Please enter this workstation's name.", None
    allowed, message = login_protection_service.registration_allowed(comp_name, db=db)
    if not allowed:
        return False, message, None
    if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
        return fail("Enter a username with 3-32 characters (letters, numbers, dot, dash or underscore).",
                    "invalid_username")
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return fail("Please enter a valid email address.", "invalid_email")
    if not isinstance(password, str) or not password:
        return fail("Enter a password.", "missing_password")
    policy = password_policy_errors(password, name, username, email)
    if policy:
        return fail(" ".join(policy), "weak_password")

    if db.one("SELECT id FROM users WHERE lower(username)=?", (username,)):
        return fail("That username is already taken.", "duplicate_username")
    if db.one("SELECT id FROM users WHERE lower(email)=?", (email,)):
        return fail("An account with this email already exists.", "duplicate_email")

    salt, digest = hash_password(password)
    created = now_str()
    uid = db.execute(
        "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,computer_name,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (name, username, email, digest, salt, "Regular User", "", "Pending", comp_name, created, created),
    )
    existing_device = db.one("SELECT id FROM devices WHERE name=? AND owner_name=?", (comp_name, name))
    if not existing_device:
        db.execute(
            "INSERT INTO devices(user_id,name,owner_name,role,address,device_id,trusted,authorized,online,"
            "notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, comp_name, name, "Regular User", "", "", 0, 0, 0,
             "Requested during registration; awaiting administrator admission.", created, created),
        )
    approval_service.create_request(
        "New User Registration", requester=name, requester_uid=uid, target=user_code(uid),
        details=f"{name} ({email}) requested access from {comp_name}.",
        payload={"user_id": uid}, db=db,
    )
    login_protection_service.record_registration_attempt(comp_name, uid, success=True, reason="submitted", db=db)
    audit_service.record(
        db, email, "Registration requested", f"{name} requested access from {comp_name}.",
        "Governance", "Info", actor_user_id=uid, outcome="Recorded",
    )
    return True, "Registration submitted for administrator approval.", uid


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------

def create_approval(
    rtype: str,
    requester: str,
    requester_uid: int | None,
    target: str,
    details: str,
    payload: dict | None = None,
    initiator_admin: dict | None = None,
    *,
    session_token: str | None = None,
) -> int:
    """Create a request for one signed Primary Administrator decision."""
    return approval_service.create_request(
        rtype, requester, requester_uid, target, details, payload=payload,
        initiator_admin=initiator_admin, session_token=session_token, db=get_db(),
    )


def admin_by_id(admin_id: int) -> dict | None:
    return get_db().one(
        "SELECT * FROM users WHERE id = ?",
        (admin_id,),
    )


def approval_verification(appr: dict, first_admin: dict | None, second_admin: dict | None) -> list[dict]:
    """Return the single administrator decision shown in the Approval Centre."""
    admin_id = appr.get("first_admin_id") or appr.get("second_admin_id") or appr.get("initiator_admin_id")
    admin = admin_by_id(admin_id) if admin_id else first_admin or second_admin
    if not admin:
        return []
    status = appr.get("status") or ""
    state = "Outstanding" if status == "Pending First Approval" else ("Rejected" if status == "Rejected" else "Approved")
    return [{"name": admin.get("name", "Primary Administrator"),
             "title": admin.get("admin_title") or "Primary Administrator",
             "state": state,
             "detail": "Approval outstanding" if state == "Outstanding" else state + f" ? {fmt_short_time(appr.get('resolved_at') or appr.get('first_approved_at'))}"}]


def approve_request(
    appr_id: int,
    admin: dict,
    *,
    session_token: str | None = None,
) -> tuple[bool, str]:
    """Record the Primary Administrator's signed decision after authorization."""
    return approval_service.approve_request(appr_id, admin, session_token=session_token, db=get_db())


def reject_request(
    appr_id: int,
    admin: dict,
    reason: str = "",
    *,
    session_token: str | None = None,
) -> tuple[bool, str]:
    """Reject a pending request immediately (no change is applied)."""
    return approval_service.reject_request(appr_id, admin, reason, session_token=session_token, db=get_db())


# ---------------------------------------------------------------------------
# Devices
# ---------------------------------------------------------------------------

def normalize_address(address: str) -> str:
    """Normalize a Bluetooth MAC address to AA:BB:CC:DD:EE:FF."""

    if not address:
        return ""

    cleaned = re.sub(r"[^0-9A-Fa-f]", "", address)

    if len(cleaned) != 12:
        return ""

    if not re.fullmatch(r"[0-9A-Fa-f]{12}", cleaned):
        return ""

    cleaned = cleaned.upper()

    return ":".join(
        cleaned[index:index + 2]
        for index in range(0, 12, 2)
    )


def device_by_address(address: str) -> dict | None:
    addr = normalize_address(address)

    if not addr:
        return None

    return get_db().one(
        "SELECT * FROM devices WHERE upper(address) = ?",
        (addr,),
    )


def ensure_device_for_user(user: dict) -> dict | None:
    db = get_db()

    dev = db.one(
        """
        SELECT *
        FROM devices
        WHERE user_id = ?
        LIMIT 1
        """,
        (user["id"],),
    )

    if dev:
        return dev

    name = user.get("computer_name") or computer_name()

    did = db.execute(
        """
        INSERT INTO devices
        (
            user_id,
            name,
            owner_name,
            role,
            address,
            device_id,
            trusted,
            authorized,
            online,
            notes,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            name,
            user["name"],
            user["role"],
            "",
            "",
            0,
            0,
            0,
            "Created from account's workstation name.",
            now_str(),
        ),
    )

    return db.one(
        "SELECT * FROM devices WHERE id = ?",
        (did,),
    )


# ---------------------------------------------------------------------------
# Messages and conversations
# ---------------------------------------------------------------------------

def conversations(user_id: int) -> list[dict]:
    db = get_db()
    rows = db.query(
        "SELECT c.*, d.name AS device_name, d.owner_name, d.address, d.online "
        "FROM conversations c LEFT JOIN devices d ON d.id=c.peer_device_id "
        "WHERE c.owner_user_id=? ORDER BY c.updated_at DESC,c.id DESC", (user_id,))
    result = []
    for conv in rows:
        last = db.one("SELECT * FROM messages WHERE conversation_id=? ORDER BY id DESC LIMIT 1", (conv["id"],))
        counts = db.one("SELECT SUM(CASE WHEN direction='in' AND read=0 THEN 1 ELSE 0 END) AS unread, "
                        "SUM(CASE WHEN status='Queued' THEN 1 ELSE 0 END) AS queued "
                        "FROM messages WHERE conversation_id=?", (conv["id"],)) or {}
        device = ({"id": conv["peer_device_id"], "name": conv.get("device_name") or "",
                   "owner_name": conv.get("owner_name") or "", "address": conv.get("address") or "",
                   "online": conv.get("online", 0)} if conv.get("peer_device_id") else None)
        result.append({**conv, **(last or {}), "conversation_id": conv["id"],
                       "peer_device_id": conv.get("peer_device_id"),
                       "peer_name": conv.get("title") or (conv.get("owner_name") or conv.get("device_name") or "Contact"),
                       "device": device, "unread": int(counts.get("unread") or 0),
                       "queued": int(counts.get("queued") or 0), "online": bool(conv.get("online"))})
    result.sort(key=lambda item: (-item["unread"], str(item.get("updated_at") or "")))
    return result


def get_or_create_conversation(user_id: int, peer_device_id: int | None, *, kind: str = "direct",
                               transfer_id: int | None = None, transfer_token: str = "",
                               title: str = "") -> int:
    db = get_db()
    dev = db.one("SELECT user_id,owner_name,name FROM devices WHERE id=?", (peer_device_id,)) if peer_device_id else None
    if kind == "transfer" and transfer_token:
        found = db.one("SELECT id FROM conversations WHERE owner_user_id=? AND kind='transfer' AND transfer_token=?",
                       (user_id, transfer_token))
        if found:
            if transfer_id is not None:
                db.execute("UPDATE conversations SET transfer_id=COALESCE(transfer_id,?),peer_user_id=COALESCE(peer_user_id,?),"
                           "peer_device_id=COALESCE(peer_device_id,?),title=CASE WHEN ?<>'' THEN ? ELSE title END,updated_at=? WHERE id=?",
                           (transfer_id, dev.get("user_id") if dev else None, peer_device_id,
                            title, title, now_str(), found["id"]))
            return int(found["id"])
    elif kind == "transfer" and transfer_id is not None:
        found = db.one("SELECT id FROM conversations WHERE owner_user_id=? AND transfer_id=?", (user_id, transfer_id))
        if found:
            return int(found["id"])
    elif peer_device_id is not None:
        found = db.one("SELECT id FROM conversations WHERE owner_user_id=? AND peer_device_id=? AND kind=?",
                       (user_id, peer_device_id, kind))
        if found:
            return int(found["id"])
    now = now_str()
    return db.execute("INSERT INTO conversations(owner_user_id,peer_user_id,peer_device_id,kind,transfer_id,transfer_token,title,created_at,updated_at) "
                      "VALUES(?,?,?,?,?,?,?,?,?)",
                      (user_id, dev.get("user_id") if dev else None, peer_device_id, kind, transfer_id, transfer_token,
                       title or (dev.get("owner_name") or dev.get("name") or "Bluetooth contact" if dev else "Conversation"), now, now))


def conversation_by_id(user_id: int, conversation_id: int) -> dict | None:
    return get_db().one("SELECT * FROM conversations WHERE owner_user_id=? AND id=?", (user_id, conversation_id))


def messages_in_conversation(user_id: int, conversation_id: int) -> list[dict]:
    return get_db().query("SELECT * FROM messages WHERE user_id=? AND conversation_id=? ORDER BY id", (user_id, conversation_id))


def mark_conversation_id_read(user_id: int, conversation_id: int) -> None:
    get_db().execute("UPDATE messages SET read=1 WHERE user_id=? AND conversation_id=? AND direction='in' AND read=0",
                     (user_id, conversation_id))


def conversation_messages(
    user_id: int,
    peer_device_id: int,
) -> list[dict]:
    return get_db().query(
        """
        SELECT *
        FROM messages
        WHERE user_id = ?
        AND peer_device_id = ?
        ORDER BY id ASC
        """,
        (user_id, peer_device_id),
    )


def mark_conversation_read(
    user_id: int,
    peer_device_id: int,
) -> None:
    get_db().execute(
        """
        UPDATE messages
        SET read = 1
        WHERE user_id = ?
        AND peer_device_id = ?
        AND direction = 'in'
        AND read = 0
        """,
        (user_id, peer_device_id),
    )


# ---------------------------------------------------------------------------
# File inspections
# ---------------------------------------------------------------------------

def record_inspection(
    user_id: int,
    filename: str,
    source_device: str,
    sha256: str,
    integrity: str,
    result: str,
    detail: str,
    file_path: str = "",
) -> int:
    return get_db().execute(
        """
        INSERT INTO inspections
        (
            user_id,
            filename,
            source_device,
            sha256,
            integrity,
            result,
            detail,
            inspected_at,
            file_path
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            filename,
            source_device,
            sha256,
            integrity,
            result,
            detail,
            now_str(),
            str(file_path),
        ),
    )
