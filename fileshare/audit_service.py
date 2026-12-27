"""Tamper-evident audit logging service.

Every audit record is appended to a SHA-256 hash chain inside a short,
serialized SQLite write transaction. SQLite triggers reject UPDATE/DELETE on
``audit_logs`` so the normal application paths cannot rewrite history.
"""
from __future__ import annotations

import datetime as _dt
import uuid

from .security.audit_integrity import GENESIS_HASH, compute_event_hash, verify_chain

_SECURITY_CATEGORIES = {
    "Authentication", "Security", "Security Actions", "Governance", "Device Admissions",
}


def _now() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _as_int(value):
    try:
        return int(value) if value is not None and str(value).strip() != "" else None
    except Exception:
        return None


def record(db, actor: str, action: str, detail: str = "", category: str = "System",
           severity: str = "Info", *, actor_user_id=None, actor_device_id: str = "",
           event_type: str = "", outcome: str = "", correlation_id: str = "",
           created_at: str | None = None) -> int:
    """Append one chained audit record. Returns the new row id."""
    from . import device_identity
    try:
        local_id = device_identity.ensure_local_identity(db)["identity_id"]
    except Exception:
        local_id = ""
    created = created_at or _now()
    event_id = str(uuid.uuid4())
    outcome_value = outcome or severity
    event_type_value = event_type or f"{category}.{action}".lower().replace(" ", "_").replace("—", "").replace("__", "_")
    row = {
        "event_id": event_id, "event_type": event_type_value, "category": category,
        "action": action, "detail": detail or "", "severity": severity, "actor": actor,
        "actor_user_id": _as_int(actor_user_id), "actor_device_id": actor_device_id or local_id,
        "outcome": outcome_value, "correlation_id": correlation_id or "", "created_at": created,
    }
    with db.write_transaction() as conn:
        last = conn.exec_driver_sql("SELECT event_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
        prev = (last[0] if last and last[0] else GENESIS_HASH)
        event_hash = compute_event_hash(row, prev)
        cur = conn.exec_driver_sql(
            "INSERT INTO audit_logs(actor,category,action,detail,severity,created_at,event_id,event_type,"
            "actor_user_id,actor_device_id,outcome,correlation_id,prev_hash,event_hash)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (row["actor"], category, action, row["detail"], severity, created,
             event_id, event_type_value, row["actor_user_id"], row["actor_device_id"],
             outcome_value, row["correlation_id"], prev, event_hash),
        )
        return int(cur.lastrowid or 0)


def verify(db) -> dict:
    rows = db.query("SELECT * FROM audit_logs ORDER BY id ASC")
    ok, broken_id, detail = verify_chain(rows)
    return {"ok": ok, "records": len(rows), "broken_id": broken_id, "detail": detail}


def log_security(db, actor: str, action: str, detail: str = "", category: str = "Security",
                 severity: str = "Warning", **kwargs) -> int:
    return record(db, actor, action, detail, category, severity, **kwargs)
