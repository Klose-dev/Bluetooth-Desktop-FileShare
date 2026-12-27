"""Cryptographic device identity: Ed25519 key pair per installation, DPAPI protected."""
from __future__ import annotations

import os
import threading
import uuid
from pathlib import Path

from .config import computer_name
from .security import b64d, b64e, dpapi_protect, dpapi_unprotect
from .security.crypto import (
    KEY_DIR, generate_signing_key, load_signing_key, private_key_raw, public_key_raw,
    sign_bytes, verify_signature,
)


def _now(db) -> str:
    from .db import now_str
    return now_str()


_IDENTITY_LOCK = threading.RLock()


def ensure_local_identity(db=None) -> dict:
    """Load (or create on first use) this installation's protected device identity."""
    with _IDENTITY_LOCK:
        return _ensure_local_identity(db)


def _ensure_local_identity(db=None) -> dict:
    from .db import get_db
    db = db or get_db()
    identity_id = (db.get_app_setting("local_identity_id", "") or "").strip()
    if identity_id:
        row = db.one("SELECT * FROM device_identities WHERE identity_id=?", (identity_id,))
        if row and Path(row["private_key_ref"]).is_file():
            try:
                blob = Path(row["private_key_ref"]).read_bytes()
                raw = dpapi_unprotect(blob)
                if len(raw) == 32:
                    return {
                        "identity_id": row["identity_id"], "public_key": row["public_key"],
                        "device_id_display": row["device_id_display"], "created_at": row["created_at"],
                        "private_key_ref": row["private_key_ref"],
                    }
            except Exception:
                pass
    # Generate a new identity (first run or unrecoverable key file).
    key = generate_signing_key()
    new_id = str(uuid.uuid4())
    display = db.get_app_setting("device_id", "") or f"BT-{new_id.split('-')[0].upper()}"
    key_path = KEY_DIR / f"device_{new_id}.key"
    key_path.parent.mkdir(parents=True, exist_ok=True)
    blob = dpapi_protect(private_key_raw(key), "FileShare device identity key")
    tmp = key_path.with_suffix(".tmp")
    tmp.write_bytes(blob)
    os.replace(tmp, key_path)
    pub = b64e(public_key_raw(key))
    created = _now(db)
    existing = db.one("SELECT identity_id FROM device_identities WHERE identity_id=?", (new_id,))
    if not existing:
        db.execute(
            "INSERT INTO device_identities(identity_id,device_id_display,computer_name,public_key,private_key_ref,created_at)"
            " VALUES(?,?,?,?,?,?)",
            (new_id, display, computer_name(), pub, str(key_path), created),
        )
    db.set_app_setting("local_identity_id", new_id)
    db.set_app_setting("device_id", display)
    return {"identity_id": new_id, "public_key": pub, "device_id_display": display,
            "created_at": created, "private_key_ref": str(key_path)}


def get_private_key(db=None):
    ident = ensure_local_identity(db)
    raw = dpapi_unprotect(Path(ident["private_key_ref"]).read_bytes())
    if b64e(public_key_raw(load_signing_key(raw))) != ident["public_key"]:
        raise RuntimeError("Local device identity key does not match the stored public key.")
    return load_signing_key(raw)


def sign_as_local(data: bytes, db=None) -> tuple[str, str, str]:
    """Return (signature_b64, public_key_b64, identity_id) using this computer's key."""
    ident = ensure_local_identity(db)
    return sign_bytes(get_private_key(db), data), ident["public_key"], ident["identity_id"]


def bind_device_identity(device_row_id: int, identity: dict | None = None, db=None) -> None:
    from .db import get_db
    db = db or get_db()
    identity = identity or ensure_local_identity(db)
    db.execute(
        "UPDATE devices SET identity_id=?, public_key=?, device_id=CASE WHEN COALESCE(device_id,'')='' THEN ? ELSE device_id END,"
        " updated_at=? WHERE id=?",
        (identity["identity_id"], identity["public_key"], identity["device_id_display"], _now(db), device_row_id),
    )


def peer_identity(identity_id: str, db=None) -> dict | None:
    from .db import get_db
    if not identity_id:
        return None
    return (db or get_db()).one("SELECT * FROM peer_identities WHERE identity_id=?", (identity_id,))


def is_trusted_signer(public_key_b64: str, db=None) -> bool:
    """A signer key is accepted only if it is this computer's key or a pinned peer key."""
    from .db import get_db
    db = db or get_db()
    try:
        local = ensure_local_identity(db)
    except Exception:
        local = None
    if local and public_key_b64 == local["public_key"]:
        return local["identity_id"]
    row = db.one("SELECT identity_id FROM peer_identities WHERE public_key=?", (public_key_b64,))
    return row["identity_id"] if row else ""


def pin_peer(identity_id: str, public_key: str, device_name: str = "", address: str = "",
             allow_new: bool = True, db=None) -> tuple[bool, str]:
    """Trust-on-first-use pinning of a peer device key. A changed key is always rejected."""
    from .db import get_db
    db = db or get_db()
    if not identity_id or not public_key:
        return False, "Peer did not present a device identity."
    now = _now(db)
    existing = db.one("SELECT * FROM peer_identities WHERE identity_id=?", (identity_id,))
    if existing and existing["public_key"] != public_key:
        try:
            from . import audit_service
            audit_service.record(
                db, "Network Service", "Bluetooth authentication failed",
                f"A peer claiming identity {identity_id} presented a different public key; connection refused.",
                "Security", "Critical", outcome="Blocked",
            )
        except Exception:
            pass
        return False, "The remote device presented a changed identity key; connection refused."
    if not existing:
        if not allow_new:
            return False, "Peer identity is not pinned yet."
        db.execute(
            "INSERT INTO peer_identities(identity_id,public_key,device_name,first_seen,last_seen,last_address)"
            " VALUES(?,?,?,?,?,?)",
            (identity_id, public_key, device_name or "", now, now, address or ""),
        )
    else:
        db.execute("UPDATE peer_identities SET last_seen=?, last_address=?, device_name=COALESCE(NULLIF(?,''), device_name) WHERE identity_id=?",
                   (now, address or existing.get("last_address", ""), device_name or "", identity_id))
    return True, ""


def verify_signature_trusted(public_key_b64: str, data: bytes, signature_b64: str, db=None) -> bool:
    return bool(is_trusted_signer(public_key_b64, db)) and verify_signature(public_key_b64, data, signature_b64)


__all__ = [
    "ensure_local_identity", "get_private_key", "sign_as_local", "bind_device_identity",
    "peer_identity", "is_trusted_signer", "pin_peer", "verify_signature_trusted",
]
