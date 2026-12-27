"""Single-administrator approvals: request-bound, expiring, Ed25519-signed decisions.

Governance model
----------------
* One active primary administrator controls privileged changes.
* A privileged change needs one signed approval. The primary administrator may
  approve or reject a request they initiated.
* Every decision signature covers the canonical request hash, a unique nonce,
  the decision (initiate / approve / reject), the administrator's account id
  and the signing timestamp. The request payload is bound through
  ``request_hash`` and requests expire after ``APPROVAL_TTL_MINUTES``.
* Signatures are verified against trusted device keys (this computer's
  DPAPI-protected identity key or a pinned peer key) before any action runs.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import uuid

from . import audit_service, authorization_service, device_identity, mfa_service, session_manager
from .db import get_db, now_str, parse_time
from .security import b64d, canonical_json, verify_signature
from .session_manager import is_elevated

APPROVAL_TTL_MINUTES = int(os.environ.get("FILESHARE_APPROVAL_TTL_MINUTES", "1440"))
PENDING_STATUSES = ("Pending First Approval",)
POLICY_KEY_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_FMT = "%Y-%m-%d %H:%M:%S"


def _fmt(dt: _dt.datetime) -> str:
    return dt.strftime(_FMT)


def _parse(value: str | None) -> _dt.datetime | None:
    try:
        return _dt.datetime.strptime(value or "", _FMT)
    except Exception:
        return None


def _safe_int(value):
    try:
        return int(value) if value is not None and str(value).strip() != "" else None
    except Exception:
        return None


def _payload_dict(appr: dict) -> dict:
    try:
        data = json.loads(appr.get("payload") or "{}")
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _payload_text(payload: dict | None) -> str:
    return canonical_json(payload or {}).decode("utf-8")


# ------------------------------------------------------------- bindings
def compute_request_hash(request_type: str, requester_user_id, target: str, details: str,
                         payload: dict | None) -> str:
    """Bind the request metadata and full payload into one SHA-256 digest."""
    body = {
        "request_type": str(request_type or ""),
        "requester_user_id": _safe_int(requester_user_id),
        "target": str(target or ""),
        "details": str(details or ""),
        "payload": payload or {},
    }
    return hashlib.sha256(canonical_json(body)).hexdigest()


def _row_request_hash(appr: dict) -> str:
    return compute_request_hash(
        appr.get("request_type"), appr.get("requester_user_id"), appr.get("target"),
        appr.get("details"), _payload_dict(appr),
    )


def _decision_message(request_hash: str, nonce: str, decision: str, admin_id: int, ts: str) -> bytes:
    return canonical_json({
        "request_hash": request_hash,
        "nonce": nonce,
        "decision": decision,
        "admin_id": int(admin_id),
        "ts": ts,
    })


def _sign_decision(db, request_hash: str, nonce: str, decision: str, admin_id: int,
                   ts: str) -> tuple[str, str, str]:
    data = _decision_message(request_hash, nonce, decision, admin_id, ts)
    sig, pub, _identity_id = device_identity.sign_as_local(data, db)
    device = device_identity.ensure_local_identity(db)["device_id_display"]
    return sig, pub, device


def _verify_decision(db, pub: str, sig: str, *, request_hash: str, nonce: str, decision: str,
                     admin_id: int, ts: str) -> bool:
    if not pub or not sig or not request_hash or not nonce or not ts:
        return False
    try:
        public_raw = b64d(pub)
    except Exception:
        return False
    if len(public_raw) != 32:
        return False
    if not device_identity.is_trusted_signer(pub, db):
        return False
    data = _decision_message(request_hash, nonce, decision, admin_id, ts)
    return verify_signature(pub, data, sig)


def _validate_fields(request_type: str, requester: str, target: str, details: str,
                     payload: dict | None) -> None:
    if not request_type or len(request_type) > 80:
        raise ValueError("A valid request type is required.")
    if not requester or len(requester) > 120:
        raise ValueError("A valid requester name is required.")
    if len(str(target or "")) > 200:
        raise ValueError("Request target is too long.")
    if len(str(details or "")) > 2000:
        raise ValueError("Request details are too long.")
    if payload is not None and not isinstance(payload, dict):
        raise ValueError("Approval payload must be a JSON object.")
    if len(_payload_text(payload or {}).encode("utf-8")) > 64 * 1024:
        raise ValueError("Approval payload is too large.")


def _notify(db, user_id, category, title, body=""):
    try:
        from . import services
        services.notify(user_id, category, title, body)
    except Exception:
        pass


def _notify_admins(db, category, title, body=""):
    try:
        from . import services
        services.notify_admins(category, title, body)
    except Exception:
        pass


def _is_primary_admin(admin: dict | None) -> bool:
    return bool(
        admin
        and admin.get("role") == "Administrator"
        and admin.get("status") == "Active"
        and admin.get("admin_title") == "Primary Administrator"
    )


def _approval_code(appr_id: int, created_at: str) -> str:
    dt = _parse(created_at)
    year = dt.year if dt else _dt.datetime.now().year
    return f"APR-{year}-{int(appr_id):03d}"


# --------------------------------------------------------------- create
def create_request(rtype: str, requester: str, requester_uid, target: str, details: str,
                   payload: dict | None = None, initiator_admin: dict | None = None,
                   session_token: str | None = None, db=None) -> int:
    db = db or get_db()
    _validate_fields(rtype, requester, target, details, payload)
    payload = dict(payload or {})
    now = _dt.datetime.now()
    created = _fmt(now)
    expires = _fmt(now + _dt.timedelta(minutes=APPROVAL_TTL_MINUTES))
    nonce = str(uuid.uuid4())
    rhash = compute_request_hash(rtype, requester_uid, target, details, payload)
    payload_text = _payload_text(payload)

    with db.writes.locked():
        if initiator_admin:
            admin, _session = authorization_service.authorize_admin_action(
                db, initiator_admin, session_token, elevated=True)
            if not _is_primary_admin(admin):
                raise PermissionError("Only the active Primary Administrator can initiate this request.")
            sig, pub, device = _sign_decision(db, rhash, nonce, "initiate", admin["id"], created)
            aid = db.execute(
                "INSERT INTO approvals(request_type,requester,requester_user_id,target,details,"
                "initiator_admin_id,first_admin_id,first_approved_at,status,payload,created_at,"
                "nonce,request_hash,expires_at,initiator_sig,initiator_signer_pub,initiator_signer_device)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (rtype, requester, requester_uid, target, details, admin["id"], admin["id"], created,
                 "Pending First Approval", payload_text, created, nonce, rhash, expires,
                 sig, pub, device),
            )
            db.execute("UPDATE approvals SET initiator_signed_at=? WHERE id=?", (created, aid))
        else:
            aid = db.execute(
                "INSERT INTO approvals(request_type,requester,requester_user_id,target,details,status,"
                "payload,created_at,nonce,request_hash,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (rtype, requester, requester_uid, target, details, "Pending First Approval",
                 payload_text, created, nonce, rhash, expires),
            )

        audit_service.record(
            db, requester, f"{rtype} requested", details, "Governance", "Info",
            actor_user_id=requester_uid, outcome="Recorded")
        _notify_admins(db, "Administrator Approval", f"{rtype} request awaiting review",
                       f"{requester} submitted a request for {target}.")
    return aid


def seed_approval(db, *, request_type: str, requester: str, requester_uid, target: str,
                  details: str, status: str, created_minutes: float, payload: dict | None = None,
                  initiator_admin_id=None, first_admin_id=None, first_approved_minutes: float | str = "",
                  second_admin_id=None, second_approved_minutes: float | str = "",
                  resolved_minutes: float | str = "") -> int:
    """Create a fully signed sample/seed approval row (used only by seeding)."""
    payload = dict(payload or {})
    created = now_str(created_minutes)

    def _t(value, default=""):
        if value in ("", None):
            return default
        return now_str(float(value))

    first_at = _t(first_approved_minutes)
    second_at = _t(second_approved_minutes)
    resolved = _t(resolved_minutes, second_at)
    nonce = str(uuid.uuid4())
    rhash = compute_request_hash(request_type, requester_uid, target, details, payload)
    pending = status in PENDING_STATUSES
    expires = now_str(60 * 24 + 60) if pending else (parse_time(created) + _dt.timedelta(minutes=APPROVAL_TTL_MINUTES)).strftime(_FMT)

    initiator_sig = initiator_pub = initiator_device = ""
    first_sig = first_pub = first_device = ""
    second_sig = second_pub = second_device = ""

    if initiator_admin_id:
        ts = first_at or created
        initiator_sig, initiator_pub, initiator_device = _sign_decision(
            db, rhash, nonce, "initiate", int(initiator_admin_id), ts)
    if first_admin_id and int(first_admin_id) != _safe_int(initiator_admin_id or -1):
        ts = first_at or created
        first_sig, first_pub, first_device = _sign_decision(
            db, rhash, nonce, "approve", int(first_admin_id), ts)
    if second_admin_id and second_at:
        decision = "reject" if status == "Rejected" else ("initiate" if int(second_admin_id) == _safe_int(initiator_admin_id) else "approve")
        second_sig, second_pub, second_device = _sign_decision(
            db, rhash, nonce, decision, int(second_admin_id), second_at)

    aid = db.execute(
        "INSERT INTO approvals(request_type,requester,requester_user_id,target,details,"
        "initiator_admin_id,first_admin_id,first_approved_at,second_admin_id,second_approved_at,"
        "status,payload,created_at,resolved_at,nonce,request_hash,expires_at,initiator_sig,"
        "initiator_signer_pub,initiator_signer_device,first_sig,first_signer_pub,first_signer_device,"
        "second_sig,second_signer_pub,second_signer_device) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (request_type, requester, requester_uid, target, details, initiator_admin_id,
         first_admin_id, first_at, second_admin_id, second_at, status, _payload_text(payload),
         created, resolved, nonce, rhash, expires, initiator_sig, initiator_pub, initiator_device,
         first_sig, first_pub, first_device, second_sig, second_pub, second_device),
    )
    if initiator_admin_id:
        db.execute("UPDATE approvals SET initiator_signed_at=? WHERE id=?", (first_at or created, aid))
    return aid


# --------------------------------------------------------------- verify
def _request_integrity_error(db, appr: dict) -> str:
    """Return '' when request binding, expiry and recorded signatures are valid."""
    rhash = appr.get("request_hash") or ""
    nonce = appr.get("nonce") or ""
    if not rhash or not nonce:
        return "This request lacks signed request-binding metadata and cannot be processed."
    if _row_request_hash(appr) != rhash:
        return "This request failed its integrity check: the recorded content no longer matches its signed request hash."
    expires = _parse(appr.get("expires_at"))
    if not expires:
        return "This request is missing its expiry bound and cannot be processed."
    if expires <= _dt.datetime.now():
        return "This approval request has expired. Submit a new request."
    initiator_id = _safe_int(appr.get("initiator_admin_id"))
    first_id = _safe_int(appr.get("first_admin_id"))
    if initiator_id:
        if first_id != initiator_id:
            return "This request has inconsistent initiator metadata."
        if not _verify_decision(
            db, appr.get("initiator_signer_pub") or "", appr.get("initiator_sig") or "",
            request_hash=rhash, nonce=nonce, decision="initiate", admin_id=initiator_id,
            ts=appr.get("initiator_signed_at") or appr.get("first_approved_at") or "",
        ):
            return "The initiator's digital signature could not be verified; this request was not processed."
    return ""


def _log_signature_failure(db, appr: dict, admin: dict, action: str, why: str) -> None:
    audit_service.record(
        db, "Approval Service", action,
        f"{_approval_code(appr.get('id', 0), appr.get('created_at', ''))}: {why}",
        "Governance", "Critical", actor_user_id=admin.get("id"), outcome="Blocked",
    )


# -------------------------------------------------------------- approve
def approve_request(appr_id: int, admin: dict, *, session_token: str | None = None,
                    db=None) -> tuple[bool, str]:
    db = db or get_db()
    ok, fresh_admin, _session, message = authorization_service.check_admin_action(
        db, admin, session_token, elevated=True)
    if not ok or not fresh_admin:
        return False, message or "Only the active Primary Administrator can approve requests."
    if not _is_primary_admin(fresh_admin):
        return False, "Only the active Primary Administrator can approve requests."

    with db.writes.locked():
        appr = db.one("SELECT * FROM approvals WHERE id=?", (appr_id,))
        if not appr:
            return False, "Request not found."
        status = appr.get("status")
        if status not in PENDING_STATUSES:
            return False, "This request has already been resolved."

        integrity_error = _request_integrity_error(db, appr)
        if integrity_error:
            audit_service.record(
                db, "Approval Service", "Approval blocked by signature verification",
                f"{_approval_code(appr_id, appr.get('created_at', ''))}: {integrity_error}",
                "Governance", "Critical", actor_user_id=fresh_admin["id"], outcome="Blocked")
            return False, integrity_error

        now_dt = _dt.datetime.now()
        now = _fmt(now_dt)
        sig, pub, device = _sign_decision(
            db, appr["request_hash"], appr["nonce"], "approve", fresh_admin["id"], now)
        try:
            actor = _execute_approval(db, appr, fresh_admin)
        except Exception as exc:
            audit_service.record(
                db, fresh_admin["name"], "Approval execution failed",
                f"Request {appr_id}: {exc}", "Governance", "Error",
                actor_user_id=fresh_admin["id"], outcome="Failed",
            )
            return False, f"The approval action could not be completed: {exc}"

        db.execute(
            "UPDATE approvals SET first_admin_id=?, first_approved_at=?, first_sig=?, "
            "first_signer_pub=?, first_signer_device=?, status='Approved', resolved_at=? "
            "WHERE id=? AND status='Pending First Approval'",
            (fresh_admin["id"], now, sig, pub, device, now, appr_id),
        )
        audit_service.record(
            db, actor, f"{appr['request_type']} approved",
            f"{_approval_code(appr_id, appr['created_at'])} approved by the primary "
            f"administrator with a cryptographically verified decision for {appr['target']}.",
            "Governance", "Success", actor_user_id=fresh_admin["id"], outcome="Approved",
        )
        requester_uid = _safe_int(appr.get("requester_user_id"))
        if requester_uid:
            _notify(
                db, requester_uid, "Administrator Approval",
                f"Your request was approved: {appr['request_type']}",
                f"Request {_approval_code(appr_id, appr['created_at'])} was approved by the administrator.")
        return True, "Approved. The change is now in effect."


# --------------------------------------------------------------- reject
def reject_request(appr_id: int, admin: dict, reason: str = "", *,
                   session_token: str | None = None, db=None) -> tuple[bool, str]:
    db = db or get_db()
    ok, fresh_admin, _session, message = authorization_service.check_admin_action(
        db, admin, session_token, elevated=True)
    if not ok or not fresh_admin:
        return False, message or "Only the active Primary Administrator can reject requests."
    if not _is_primary_admin(fresh_admin):
        return False, "Only the active Primary Administrator can reject requests."

    reason = str(reason or "").strip()[:500]
    with db.writes.locked():
        appr = db.one("SELECT * FROM approvals WHERE id=?", (appr_id,))
        if not appr:
            return False, "Request not found."
        if appr.get("status") not in PENDING_STATUSES:
            return False, "This request has already been resolved."

        # Request binding must be intact; expiry does not block a rejection.
        rhash, nonce = appr.get("request_hash") or "", appr.get("nonce") or ""
        if not rhash or not nonce or _row_request_hash(appr) != rhash:
            audit_service.record(
                db, "Approval Service", "Rejection blocked by integrity check",
                f"{_approval_code(appr_id, appr.get('created_at', ''))}: request hash mismatch.",
                "Governance", "Critical", actor_user_id=fresh_admin["id"], outcome="Blocked")
            return False, "This request failed its integrity check and cannot be processed."

        now = _fmt(_dt.datetime.now())
        sig, pub, device = _sign_decision(
            db, rhash, nonce, "reject", fresh_admin["id"], now)
        db.execute(
            "UPDATE approvals SET first_admin_id=?, first_approved_at=?, first_sig=?, "
            "first_signer_pub=?, first_signer_device=?, status='Rejected', resolved_at=? "
            "WHERE id=? AND status='Pending First Approval'",
            (fresh_admin["id"], now, sig, pub, device, now, appr_id),
        )
        detail = (f"{_approval_code(appr_id, appr['created_at'])} ({appr['request_type']} for "
                  f"{appr['target']}) rejected by {fresh_admin['name']}.")
        if reason:
            detail += f" Reason: {reason}"
        if appr.get("request_type") == "New User Registration":
            # Rejection resolves immediately: the pending registration and its device request are closed.
            uid = _safe_int(_payload_dict(appr).get("user_id"))
            if uid:
                db.execute("UPDATE users SET status='Rejected', updated_at=? WHERE id=? AND status='Pending'",
                           (now, uid))
                db.execute("UPDATE devices SET authorized=0, trusted=0, online=0, updated_at=? WHERE user_id=?",
                           (now, uid))
                _notify(db, uid, "Administrator Approval", "Your registration was rejected",
                        "A network administrator rejected your registration request.")
        audit_service.record(
            db, fresh_admin["name"], "Request rejected", detail, "Governance", "Warning",
            actor_user_id=fresh_admin["id"], outcome="Rejected",
        )
        requester_uid = _safe_int(appr.get("requester_user_id"))
        if requester_uid:
            _notify(
                db, requester_uid, "Administrator Approval",
                f"Request rejected: {appr['request_type']}",
                f"Request {_approval_code(appr_id, appr['created_at'])} was rejected by an administrator."
                + (f" Reason: {reason}" if reason else ""),
            )
        return True, "Request rejected. No change was applied."


# ------------------------------------------------------------- execution
def _execute_approval(db, appr: dict, admin: dict) -> str:
    rtype = appr.get("request_type") or ""
    payload = _payload_dict(appr)
    actor = admin["name"]

    if rtype == "New User Registration":
        uid = _safe_int(payload.get("user_id"))
        if not uid:
            raise ValueError("Registration approval has no user ID.")
        user = db.one("SELECT * FROM users WHERE id=?", (uid,))
        if not user:
            raise ValueError("The registration account no longer exists.")
        if user.get("status") != "Pending":
            raise ValueError("The registration account is no longer pending.")
        db.execute("UPDATE users SET status='Active', updated_at=? WHERE id=?", (now_str(), uid))
        db.execute(
            "UPDATE devices SET authorized=1, trusted=1, updated_at=? WHERE user_id=? AND name=?",
            (now_str(), uid, user.get("computer_name", "")),
        )
        _notify(db, uid, "Administrator Approval", "Your account has been approved",
                "You can now sign in and start sharing files over Bluetooth.")
        actor = admin["name"]

    elif rtype == "New Device Admission":
        did = _safe_int(payload.get("device_id"))
        if not did:
            raise ValueError("Device admission request has no device ID.")
        dev = db.one("SELECT * FROM devices WHERE id=?", (did,))
        if not dev:
            raise ValueError("The requested device no longer exists.")
        identity_id = str(payload.get("identity_id") or "").strip()
        public_key = str(payload.get("public_key") or "").strip()
        if public_key:
            try:
                if len(b64d(public_key)) != 32:
                    raise ValueError
            except Exception:
                raise ValueError("The admission request carries an invalid device public key.")
            if dev.get("public_key") and dev["public_key"] != public_key:
                raise ValueError("The device's public key conflicts with the key already bound to it.")
            if identity_id:
                pinned = device_identity.pin_peer(identity_id, public_key, dev.get("name", ""),
                                                 dev.get("address", ""), allow_new=True, db=db)
                if not pinned[0]:
                    raise ValueError(pinned[1])
            db.execute("UPDATE devices SET identity_id=?, public_key=?, authorized=1, trusted=1, "
                       "notes=?, updated_at=? WHERE id=?",
                       (identity_id or dev.get("identity_id") or "", public_key,
                        "Admitted to the authorized network after primary-administrator approval.",
                        now_str(), did))
        else:
            db.execute("UPDATE devices SET authorized=1, trusted=1, notes=?, updated_at=? WHERE id=?",
                       ("Admitted to the authorized network after primary-administrator approval.",
                        now_str(), did))
        if dev.get("user_id"):
            db.execute("UPDATE users SET status='Active', updated_at=? WHERE id=? AND status='Pending'",
                       (now_str(), dev["user_id"]))

    elif rtype == "Device Revocation":
        did = _safe_int(payload.get("device_id"))
        if not did:
            raise ValueError("Device revocation request has no device ID.")
        dev = db.one("SELECT id FROM devices WHERE id=?", (did,))
        if not dev:
            raise ValueError("The requested device no longer exists.")
        db.execute("UPDATE devices SET authorized=0, trusted=0, online=0, revoked_at=?, notes=?, updated_at=? WHERE id=?",
                   (now_str(), "Trust and network authorization revoked by administrators.", now_str(), did))

    elif rtype in ("Safe Mode Activation", "Safe Mode Deactivation"):
        value = payload.get("safe_mode")
        if value is None:
            value = "1" if rtype == "Safe Mode Activation" else "0"
        value = "1" if str(value) == "1" else "0"
        # Safe Mode only toggles an audited incident posture; authentication, encrypted
        # transport, device authorization, scanning, quarantine, checksums and consent
        # are never relaxed.
        db.set_app_setting("safe_mode", value)
        _notify_admins(db, "Security Alert", f"Safe Mode {'activated' if value == '1' else 'deactivated'}",
                       "The primary administrator approved the posture change. All baseline security controls remain enforced.")

    elif rtype == "Administrator Role Change":
        uid = _safe_int(payload.get("user_id"))
        title = str(payload.get("admin_title") or "Primary Administrator").strip()
        if not uid:
            raise ValueError("Administrator role request has no user ID.")
        if title != "Primary Administrator":
            raise ValueError("Single-administrator mode only supports the Primary Administrator position.")
        target = db.one("SELECT * FROM users WHERE id=?", (uid,))
        if not target:
            raise ValueError("The target account no longer exists.")
        if target.get("role") == "Administrator":
            raise ValueError("This account already holds an administrator position.")
        if target.get("status") != "Active":
            raise ValueError("Only an active account can be appointed as administrator.")
        admins = db.query("SELECT id, admin_title FROM users WHERE role='Administrator' AND status='Active'")
        if admins:
            raise ValueError("The primary administrator position is already filled.")
        db.execute("UPDATE users SET role='Administrator', admin_title=?, updated_at=? WHERE id=?",
                   (title, now_str(), uid))
        _notify(db, uid, "Administrator Approval", "Your role was updated",
                f"You are now a designated administrator ({title}).")
        session_manager.revoke_all_for_user(uid, db=db)

    elif rtype == "User Suspension":
        uid = _safe_int(payload.get("user_id"))
        if not uid:
            raise ValueError("Suspension request has no user ID.")
        target = db.one("SELECT * FROM users WHERE id=?", (uid,))
        if not target:
            raise ValueError("The target account no longer exists.")
        if target.get("role") == "Administrator":
            raise ValueError("The primary administrator account cannot be suspended through this workflow.")
        db.execute("UPDATE users SET status='Suspended', updated_at=? WHERE id=?", (now_str(), uid))
        session_manager.revoke_all_for_user(uid, db=db)
        db.execute("UPDATE devices SET online=0 WHERE user_id=?", (uid,))
        _notify(db, uid, "Administrator Approval", "Your account has been suspended",
                "Contact a network administrator for details.")

    elif rtype == "User Reactivation":
        uid = _safe_int(payload.get("user_id"))
        if not uid:
            raise ValueError("Reactivation request has no user ID.")
        target = db.one("SELECT * FROM users WHERE id=?", (uid,))
        if not target:
            raise ValueError("The target account no longer exists.")
        if target.get("status") != "Suspended":
            raise ValueError("Only suspended accounts can be reactivated.")
        db.execute("UPDATE users SET status='Active', updated_at=? WHERE id=?", (now_str(), uid))
        _notify(db, uid, "Administrator Approval", "Your account has been reactivated",
                "You can sign in again.")

    elif rtype == "Security Policy Change":
        policy = str(payload.get("policy") or payload.get("name") or "").strip()
        if not POLICY_KEY_PATTERN.fullmatch(policy):
            raise ValueError("The policy identifier is invalid.")
        value = payload.get("value", payload.get(policy, "1"))
        db.set_app_setting(f"policy_{policy}", str(value)[:200])

    elif rtype == "MFA Reset":
        uid = _safe_int(payload.get("user_id"))
        if not uid:
            raise ValueError("MFA reset request has no user ID.")
        target = db.one("SELECT * FROM users WHERE id=?", (uid,))
        if not target:
            raise ValueError("The target account no longer exists.")
        mfa_service.disable_mfa(uid, actor=admin["name"],
                               reason=f"Primary-administrator MFA reset ({_approval_code(appr['id'], appr.get('created_at', ''))}).",
                               db=db)
        session_manager.revoke_all_for_user(uid, db=db)
        _notify(db, uid, "Security Alert", "Two-factor authentication was reset",
                "The primary administrator approved resetting MFA for your account. Enroll again at next sign-in.")

    else:
        raise ValueError(f"Unsupported approval type: {rtype}")

    return actor
