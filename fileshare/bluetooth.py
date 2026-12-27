"""Real Windows Bluetooth RFCOMM transport for FileShare peers.

Two computers running Bluetooth Desktop FileShare exchange files and private
messages directly over an RFCOMM channel (no cloud server involved).

A TCP loopback mode exists strictly for automated tests and is enabled with
FILESHARE_TEST_TRANSPORT=tcp.
"""
from __future__ import annotations

import ctypes
from collections import deque
import hashlib
import json
import os
import shutil
import socket
import struct
import sys
import threading
import time
import uuid
from ctypes import wintypes
from pathlib import Path

from PySide6.QtCore import QObject, Signal

from . import security, services
from . import device_identity
from .config import (APP_DIR, QUARANTINE_DIR, RFCOMM_CHANNEL, RFCOMM_LISTEN_ADDRESS,
                     PROTOCOL_VERSION, STAGING_DIR, TCP_TEST_PORT, transport_mode)
from .db import get_db, now_str

MAX_FRAME = 1024 * 1024
CHUNK = 64 * 1024
OFFER_TIMEOUT = 90.0


# --------------------------------------------------------------- helpers
def recv_exact(conn: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        data = conn.recv(min(65536, remaining))
        if not data:
            raise ConnectionError("The remote computer closed the connection.")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def send_frame(conn: socket.socket, obj: dict) -> None:
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    conn.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(conn: socket.socket) -> dict:
    header = recv_exact(conn, 4)
    length = struct.unpack(">I", header)[0]
    if length <= 0 or length > MAX_FRAME:
        raise ValueError("Invalid frame received.")
    return json.loads(recv_exact(conn, length).decode("utf-8"))


def safe_filename(name: str) -> str:
    base = Path(str(name).replace("\\", "/")).name.strip()
    cleaned = "".join(ch for ch in base if ch.isprintable() and ch not in '<>:"/\\|?*').strip(". ")
    return cleaned or "received_file"


def unique_path(folder: Path, filename: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    candidate = folder / filename
    if not candidate.exists():
        return candidate
    stem = Path(filename).stem
    suffix = Path(filename).suffix
    n = 1
    while True:
        candidate = folder / f"{stem} ({n}){suffix}"
        if not candidate.exists():
            return candidate
        n += 1


def normalize_address(address: str) -> str:
    return ":".join(p.strip().upper() for p in (address or "").replace("-", ":").split(":")) if address else ""


def friendly_connect_error(exc: Exception, peer: str = "") -> str:
    text = f"{type(exc).__name__}: {exc}"
    code = getattr(exc, "winerror", None)
    if code in (10051, 10064, 10065) or "unreachable" in str(exc).lower() or "timed out" in str(exc).lower():
        return f"Could not reach {peer or 'the device'}. Make sure Bluetooth is on, the computer is paired, in range, and running FileShare."
    if code in (10061, 10049) or "refused" in str(exc).lower():
        return f"Connection refused. Make sure Bluetooth Desktop FileShare is running on {peer or 'the remote computer'}."
    if isinstance(exc, PermissionError):
        return str(exc)
    if isinstance(exc, ConnectionError):
        return str(exc)
    return f"Bluetooth transport error: {text}"


# ------------------------------------------------- Windows adapter discovery
class _FindRadioParams(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD)]


class _SearchParams(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("fReturnAuthenticated", wintypes.BOOL),
        ("fReturnRemembered", wintypes.BOOL),
        ("fReturnUnknown", wintypes.BOOL),
        ("fReturnConnected", wintypes.BOOL),
        ("fIssueInquiry", wintypes.BOOL),
        ("cTimeoutMultiplier", ctypes.c_ubyte),
        ("hRadio", wintypes.HANDLE),
    ]


class _SystemTime(ctypes.Structure):
    _fields_ = [("wYear", wintypes.WORD), ("wMonth", wintypes.WORD), ("wDayOfWeek", wintypes.WORD),
                ("wDay", wintypes.WORD), ("wHour", wintypes.WORD), ("wMinute", wintypes.WORD),
                ("wSecond", wintypes.WORD), ("wMilliseconds", wintypes.WORD)]


class _DeviceInfo(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("Address", ctypes.c_ulonglong),
        ("ulClassofDevice", wintypes.ULONG),
        ("fConnected", wintypes.BOOL),
        ("fRemembered", wintypes.BOOL),
        ("fAuthenticated", wintypes.BOOL),
        ("stLastSeen", _SystemTime),
        ("stLastUsed", _SystemTime),
        ("szName", wintypes.WCHAR * 248),
    ]


def bluetooth_radio_available() -> bool:
    """Return whether Windows currently exposes at least one Bluetooth radio."""
    if os.name != "nt":
        return False
    try:
        bth = ctypes.WinDLL("bthprops.cpl")
        bth.BluetoothFindFirstRadio.argtypes = [
            ctypes.POINTER(_FindRadioParams), ctypes.POINTER(wintypes.HANDLE)
        ]
        bth.BluetoothFindFirstRadio.restype = ctypes.c_void_p
        bth.BluetoothFindRadioClose.argtypes = [ctypes.c_void_p]
        bth.BluetoothFindRadioClose.restype = wintypes.BOOL
        params = _FindRadioParams()
        params.dwSize = ctypes.sizeof(params)
        radio = wintypes.HANDLE()
        search = bth.BluetoothFindFirstRadio(ctypes.byref(params), ctypes.byref(radio))
        if not search:
            return False
        try:
            return bool(radio.value)
        finally:
            bth.BluetoothFindRadioClose(search)
            if radio.value:
                ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(radio)
    except Exception:
        return False


def _addr_string(raw: int) -> str:
    b = int(raw).to_bytes(8, "little")[:6]
    return ":".join(f"{x:02X}" for x in reversed(b))


def discover_bluetooth_devices(inspect_only: bool = False, timeout_multiplier: int = 3) -> list[dict]:
    """Enumerate nearby/remembered Bluetooth devices using the Windows API."""
    if os.name != "nt":
        return []
    try:
        bth = ctypes.WinDLL("bthprops.cpl")
    except Exception:
        return []
    sp = _SearchParams()
    sp.dwSize = ctypes.sizeof(sp)
    if inspect_only:
        sp.fReturnAuthenticated = True
        sp.fReturnRemembered = True
        sp.fReturnConnected = True
        sp.fIssueInquiry = False
    else:
        sp.fReturnAuthenticated = True
        sp.fReturnRemembered = True
        sp.fReturnUnknown = True
        sp.fReturnConnected = True
        sp.fIssueInquiry = True
        sp.cTimeoutMultiplier = max(1, min(6, int(timeout_multiplier)))
    bth.BluetoothFindFirstDevice.argtypes = [ctypes.POINTER(_SearchParams), ctypes.POINTER(_DeviceInfo)]
    bth.BluetoothFindFirstDevice.restype = ctypes.c_void_p
    bth.BluetoothFindNextDevice.argtypes = [ctypes.c_void_p, ctypes.POINTER(_DeviceInfo)]
    bth.BluetoothFindNextDevice.restype = wintypes.BOOL
    bth.BluetoothFindDeviceClose.argtypes = [ctypes.c_void_p]
    bth.BluetoothFindDeviceClose.restype = wintypes.BOOL
    di = _DeviceInfo()
    di.dwSize = ctypes.sizeof(di)
    found: list[dict] = []
    try:
        handle = bth.BluetoothFindFirstDevice(ctypes.byref(sp), ctypes.byref(di))
        while handle:
            found.append({
                "name": (di.szName or "").strip() or "Unnamed Bluetooth device",
                "address": _addr_string(di.Address),
                "connected": bool(di.fConnected),
                "remembered": bool(di.fRemembered),
                "authenticated": bool(di.fAuthenticated),
            })
            if not bth.BluetoothFindNextDevice(handle, ctypes.byref(di)):
                break
        if handle:
            bth.BluetoothFindDeviceClose(handle)
    except Exception:
        pass
    # De-duplicate by address.
    unique: dict[str, dict] = {}
    for item in found:
        unique.setdefault(item["address"], item)
    return list(unique.values())


# ---------------------------------------------------------- Bluetooth service
class BTService(QObject):
    availability_changed = Signal(bool, str)
    discovery_finished = Signal(list)
    incoming_offer = Signal(dict)
    transfer_updated = Signal(int)
    message_updated = Signal(int)
    device_updated = Signal(int)
    incoming_file = Signal(int)
    notification_added = Signal()
    ping_result = Signal(int, bool, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.mode = transport_mode()
        self.current_user: dict | None = None
        self.local_address = ""
        self.local_port = 0
        self.listen_port: int | None = None
        self.available = False
        self.availability_reason = "Not started"
        self._server: socket.socket | None = None
        self._server_thread: threading.Thread | None = None
        self._running = False
        self._pending_offers: dict[str, dict] = {}
        self._controls: dict[int, dict] = {}
        self._pending_lock = threading.Lock()
        self._message_queues: dict[str, deque[int]] = {}
        self._active_message_queues: set[str] = set()
        self._message_queue_lock = threading.Lock()

    # ----------------------------------------------------------- lifecycle
    def start(self, user: dict) -> None:
        self.current_user = dict(user)
        self._running = True
        self._server_thread = threading.Thread(target=self._server_loop, name="FileShare-BT-Server", daemon=True)
        self._server_thread.start()

    def stop(self) -> None:
        self._running = False
        if self._server:
            try:
                self._server.close()
            except Exception:
                pass
        with self._pending_lock:
            for pending in self._pending_offers.values():
                pending["accepted"] = False
                pending["event"].set()
            self._pending_offers.clear()
        for ctl in list(self._controls.values()):
            ctl["cancel"] = True
            ctl["pause"].set()
            sock = ctl.get("sock")
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
        self._controls.clear()

    def _bind_server(self) -> socket.socket:
        if self.mode == "tcp":
            self.local_port = int(self.listen_port or os.environ.get("FILESHARE_TCP_LISTEN_PORT", str(TCP_TEST_PORT)))
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", self.local_port))
            srv.listen(8)
            srv.settimeout(0.6)
            self.local_address = "127.0.0.1"
            return srv
        srv = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        srv.bind((RFCOMM_LISTEN_ADDRESS, RFCOMM_CHANNEL))
        srv.listen(6)
        srv.settimeout(0.6)
        self.local_address = str(srv.getsockname()[0]).upper()
        try:
            get_db().set_app_setting("bt_address", self.local_address)
        except Exception:
            pass
        return srv

    def _server_loop(self) -> None:
        retry_delay = 1.0
        while self._running:
            if self.mode == "rfcomm" and not bluetooth_radio_available():
                self.available = False
                self.availability_reason = "Bluetooth adapter is turned off or unavailable."
                self.availability_changed.emit(False, self.availability_reason)
                time.sleep(2.0)
                continue
            try:
                self._server = self._bind_server()
                self.available = True
                retry_delay = 1.0
                if self.mode == "tcp":
                    self.availability_reason = f"Test transport listening on 127.0.0.1:{self.local_port}"
                else:
                    self.availability_reason = f"RFCOMM channel {RFCOMM_CHANNEL} active on {self.local_address}"
                self.availability_changed.emit(True, self.availability_reason)
                while self._running:
                    try:
                        conn, peer = self._server.accept()
                    except socket.timeout:
                        if self.mode == "rfcomm" and not bluetooth_radio_available():
                            raise OSError("Bluetooth adapter is turned off or unavailable.")
                        continue
                    except OSError:
                        if self._running:
                            raise
                        break
                    except Exception:
                        continue
                    peer_addr = str(peer[0]).upper()
                    threading.Thread(target=self._handle_client, args=(conn, peer_addr),
                                     name="FileShare-BT-Client", daemon=True).start()
            except Exception as exc:
                if not self._running:
                    break
                self.available = False
                if self.mode == "tcp":
                    self.availability_reason = f"Test transport could not start: {exc}"
                else:
                    code = getattr(exc, "winerror", None)
                    if code == 10048:
                        self.availability_reason = f"RFCOMM channel {RFCOMM_CHANNEL} is already in use by another program."
                    elif not bluetooth_radio_available():
                        self.availability_reason = "Bluetooth adapter is turned off or unavailable."
                    else:
                        self.availability_reason = f"Bluetooth transport unavailable: {exc}"
                self.availability_changed.emit(False, self.availability_reason)
            finally:
                if self._server is not None:
                    try:
                        self._server.close()
                    except Exception:
                        pass
                    self._server = None
            if self._running:
                time.sleep(retry_delay)
                retry_delay = min(retry_delay * 2.0, 5.0)

    # ------------------------------------------------------- peer handling
    def _target(self, address: str) -> tuple:
        address = (address or "").strip()
        if self.mode == "tcp":
            if ":" in address:
                host, port = address.rsplit(":", 1)
                return (host, int(port))
            return (address or "127.0.0.1", TCP_TEST_PORT)
        return (address.upper(), RFCOMM_CHANNEL)

    def _open_socket(self, address: str, timeout: float = 15.0) -> socket.socket:
        if self.mode == "tcp":
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        else:
            sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        try:
            sock.settimeout(timeout)
            sock.connect(self._target(address))
            return sock
        except Exception:
            sock.close()
            raise

    def _hello_payload(self) -> dict:
        user = self.current_user or {}
        ephemeral = security.generate_ephemeral_x25519()
        unsigned = {
            "type": "hello",
            "device_id": services.local_device_id(),
            "device_name": services.local_device_name(),
            "user_name": user.get("name", "FileShare user"),
            "bluetooth_address": self.local_address,
            "version": "3.0.0",
            "protocol": PROTOCOL_VERSION,
            "identity_id": device_identity.ensure_local_identity()["identity_id"],
            "public_key": device_identity.ensure_local_identity()["public_key"],
            "ephemeral_key": security.b64e(security.ephemeral_public_raw(ephemeral)),
            "nonce": uuid.uuid4().hex,
        }
        signature, _pub, _identity = device_identity.sign_as_local(security.canonical_json(unsigned))
        return {**unsigned, "signature": signature, "_ephemeral_private": ephemeral}

    @staticmethod
    def _wire_hello(payload: dict) -> dict:
        return {key: value for key, value in payload.items() if not key.startswith("_")}

    def _validate_signed_peer(self, payload: dict, db, expected_nonce: str | None = None,
                              admitted_device: dict | None = None) -> bool:
        signature = str(payload.get("signature") or "")
        public_key = str(payload.get("public_key") or "")
        identity_id = str(payload.get("identity_id") or "")
        if not signature or not public_key or not identity_id:
            return False
        unsigned = {key: value for key, value in payload.items() if key != "signature" and not key.startswith("_")}
        if expected_nonce is not None and unsigned.get("peer_nonce") != expected_nonce:
            return False
        if not security.verify_signature(public_key, security.canonical_json(unsigned), signature):
            return False
        trusted_identity = device_identity.is_trusted_signer(public_key, db)
        if trusted_identity:
            return trusted_identity == identity_id
        # First-use pinning is allowed only for a device already admitted by the
        # Primary Administrator. Bluetooth pairing protects this initial link.
        if not (admitted_device and admitted_device.get("authorized") and admitted_device.get("trusted")):
            return False
        if ((admitted_device.get("identity_id") and admitted_device["identity_id"] != identity_id)
                or (admitted_device.get("public_key") and admitted_device["public_key"] != public_key)):
            return False
        ok, _reason = device_identity.pin_peer(identity_id, public_key,
                                               admitted_device.get("name", ""),
                                               admitted_device.get("address", ""),
                                               allow_new=True, db=db)
        if ok:
            db.execute("UPDATE devices SET identity_id=?,public_key=?,updated_at=? WHERE id=?",
                       (identity_id, public_key, now_str(), admitted_device["id"]))
        return bool(ok)

    def _accept_hello(self, conn, hello: dict, db, admitted_device: dict | None) -> tuple[dict, dict]:
        if hello.get("protocol") != PROTOCOL_VERSION or not self._validate_signed_peer(
                hello, db, admitted_device=admitted_device):
            raise PermissionError("The remote device identity could not be verified. Re-admit or re-pair the device.")
        local = device_identity.ensure_local_identity(db)
        ephemeral = security.generate_ephemeral_x25519()
        ack = {
            "type": "hello_ack", "identity_id": local["identity_id"], "public_key": local["public_key"],
            "device_name": services.local_device_name(),
            "ephemeral_key": security.b64e(security.ephemeral_public_raw(ephemeral)),
            "nonce": uuid.uuid4().hex, "peer_nonce": hello.get("nonce", ""), "protocol": PROTOCOL_VERSION,
        }
        signature, _pub, _identity = device_identity.sign_as_local(security.canonical_json(ack), db)
        ack["signature"] = signature
        shared = security.exchange_x25519(ephemeral, security.b64d(hello["ephemeral_key"]))
        transcript = security.canonical_json({"hello": self._wire_hello(hello), "ack": ack})
        client_to_server, server_to_client = security.derive_session_keys(shared, hashlib.sha256(transcript).digest())
        send_frame(conn, ack)
        session = {"receive_key": client_to_server, "send_key": server_to_client,
                   "peer_identity_id": hello["identity_id"]}
        return ack, session

    def _connect_and_hello(self, address: str) -> tuple[socket.socket, dict]:
        conn = self._open_socket(address)
        hello = self._hello_payload()
        try:
            send_frame(conn, self._wire_hello(hello))
            conn.settimeout(30)
            reply = recv_frame(conn)
        except Exception:
            conn.close()
            raise
        if reply.get("type") == "reject":
            conn.close()
            raise PermissionError(reply.get("reason") or "Connection rejected by the remote computer.")
        if reply.get("type") != "hello_ack":
            conn.close()
            raise ConnectionError("Unexpected response during Bluetooth handshake.")
        admitted_device = services.device_by_address(address)
        if not self._validate_signed_peer(reply, get_db(), expected_nonce=hello.get("nonce"),
                                          admitted_device=admitted_device):
            conn.close()
            raise PermissionError("The remote computer did not prove its trusted device identity.")
        shared = security.exchange_x25519(hello["_ephemeral_private"], security.b64d(reply["ephemeral_key"]))
        transcript = security.canonical_json({"hello": self._wire_hello(hello), "ack": reply})
        client_to_server, server_to_client = security.derive_session_keys(shared, hashlib.sha256(transcript).digest())
        reply["_session"] = {"send_key": client_to_server, "receive_key": server_to_client,
                             "peer_identity_id": reply["identity_id"]}
        return conn, reply

    def _handle_client(self, conn: socket.socket, peer_addr: str) -> None:
        db = get_db()
        user = self.current_user
        if not user:
            conn.close()
            return
        try:
            conn.settimeout(60)
            hello = recv_frame(conn)
        except Exception:
            conn.close()
            return
        if hello.get("type") != "hello":
            try:
                send_frame(conn, {"type": "reject", "reason": "Incompatible protocol."})
            except Exception:
                pass
            conn.close()
            return

        device = None
        if self.mode == "rfcomm":
            device = services.device_by_address(peer_addr)
            if not device:
                device = db.one("SELECT * FROM devices WHERE device_id=? AND device_id<>''", (hello.get("device_id", ""),))
        else:
            device = db.one("SELECT * FROM devices WHERE device_id=? AND device_id<>''", (hello.get("device_id", ""),))
            if not device:
                device = db.one("SELECT * FROM devices WHERE upper(address)=?", (peer_addr,))

        if self.mode == "rfcomm":
            authorized = bool(device and device.get("authorized") and device.get("trusted"))
            if not authorized:
                if services.safe_mode_active():
                    services.audit(
                        "Network Service", "Safe Mode admission",
                        f"Allowed {hello.get('device_name', 'unknown device')} ({peer_addr}) while Safe Mode is active.",
                        "Device Admissions", "Warning",
                    )
                else:
                    services.audit(
                        "Network Service", "Blocked unapproved device",
                        f"Rejected RFCOMM connection from {hello.get('device_name', 'unknown device')} ({peer_addr}).",
                        "Device Admissions", "Warning",
                    )
                    try:
                        send_frame(conn, {"type": "reject",
                                          "reason": "This computer is not an authorized network member. Ask an administrator to admit the device."})
                    except Exception:
                        pass
                    conn.close()
                    return

        if device and ((device.get("identity_id") and device.get("identity_id") != hello.get("identity_id"))
                       or (device.get("public_key") and device.get("public_key") != hello.get("public_key"))):
            try:
                send_frame(conn, {"type": "reject", "reason": "The trusted device key does not match this connection."})
            except Exception:
                pass
            conn.close()
            return

        try:
            _ack, session = self._accept_hello(conn, hello, db, device)
        except Exception as exc:
            try:
                send_frame(conn, {"type": "reject", "reason": str(exc)})
            except Exception:
                pass
            conn.close()
            return

        remote_user = db.one("SELECT name FROM users WHERE id=?", (device.get("user_id"),)) if device and device.get("user_id") else None
        sender_name = ((remote_user or {}).get("name") or (device or {}).get("owner_name")
                       or hello.get("user_name") or "Remote user")
        sender_device = hello.get("device_name") or (device or {}).get("name") or "Remote computer"
        if device:
            db.execute("UPDATE devices SET online=1, last_seen=? WHERE id=?", (now_str(), device["id"]))
            self.device_updated.emit(device["id"])

        try:
            while self._running:
                try:
                    frame = recv_frame(conn)
                except socket.timeout:
                    break
                except Exception:
                    break
                ftype = frame.get("type")
                if ftype == "message":
                    self._receive_message(conn, frame, hello, device, peer_addr, sender_name, sender_device, session)
                elif ftype == "offer":
                    keep = self._receive_offer(conn, frame, hello, device, peer_addr, sender_name, sender_device)
                    if not keep:
                        break
                elif ftype == "bye":
                    break
                else:
                    send_frame(conn, {"type": "error", "reason": "Unsupported request."})
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _receive_message(self, conn, frame, hello, device, peer_addr, sender_name, sender_device, session) -> None:
        db = get_db()
        user = self.current_user
        sender_identity = str(frame.get("sender_device_identity") or "")
        transport_id = str(frame.get("transport_id") or "")
        try:
            if sender_identity != session.get("peer_identity_id") or not transport_id:
                raise ValueError("Message identity is missing or does not match the authenticated peer.")
            nonce = security.b64d(str(frame.get("nonce") or ""))
            ciphertext = security.b64d(str(frame.get("ciphertext") or ""))
            aad = f"{sender_identity}\0{transport_id}".encode("utf-8")
            payload = json.loads(security.aes_gcm_decrypt(session["receive_key"], nonce, ciphertext, aad).decode("utf-8"))
            body = str(payload.get("body") or "")[:4000]
            created = str(payload.get("created_at") or now_str())
            transfer_token = str(payload.get("transfer_token") or "")[:80]
            if not body.strip():
                raise ValueError("Message body is empty.")
        except Exception:
            self._send_message_ack(conn, session, transport_id, False)
            return
        prior = db.one("SELECT id FROM messages WHERE direction='in' AND sender_device_identity=? AND transport_id=?",
                       (sender_identity, transport_id))
        if prior:
            self._send_message_ack(conn, session, transport_id, True, prior["id"], duplicate=True)
            return
        if transfer_token:
            conv_id = services.get_or_create_conversation(
                user["id"], device["id"] if device else None, kind="transfer",
                transfer_token=transfer_token, title=f"Transfer with {sender_name}")
        else:
            conv_id = services.get_or_create_conversation(user["id"], device["id"] if device else None)
        sender_user_id = device.get("user_id") if device else None
        try:
            msg_id = db.execute(
                "INSERT INTO messages(user_id,peer_device_id,conversation_id,sender_user_id,recipient_user_id,"
                "sender_device_identity,transport_id,peer_name,peer_address,direction,body,status,read,created_at,delivered_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (user["id"], device["id"] if device else None, conv_id, sender_user_id, user["id"],
                 sender_identity, transport_id, sender_name, peer_addr, "in", body,
                 "Received", 0, created, now_str()),
            )
        except Exception:
            prior = db.one("SELECT id FROM messages WHERE direction='in' AND sender_device_identity=? AND transport_id=?",
                           (sender_identity, transport_id))
            if prior:
                self._send_message_ack(conn, session, transport_id, True, prior["id"], duplicate=True)
                return
            self._send_message_ack(conn, session, transport_id, False)
            return
        db.execute("UPDATE conversations SET updated_at=? WHERE id=?", (now_str(), conv_id))
        # Private message contents are never written to the audit trail.
        try:
            self._send_message_ack(conn, session, transport_id, True, msg_id)
        except Exception:
            pass
        if services.user_setting(user["id"], "notify_new_messages", "1") == "1":
            preview = "Open Messages to read the new private message." if services.user_setting(
                user["id"], "hide_message_previews", "0") == "1" else body
            services.notify(user["id"], "New Message", f"New message from {sender_name}", preview)
        self.message_updated.emit(msg_id)
        self.notification_added.emit()

    @staticmethod
    def _send_message_ack(conn, session: dict, transport_id: str, ok: bool,
                          message_id: int | None = None, duplicate: bool = False) -> None:
        nonce = os.urandom(12)
        aad = f"message-ack\0{transport_id}".encode("utf-8")
        payload = security.canonical_json({"transport_id": transport_id, "ok": bool(ok),
                                           "id": message_id, "duplicate": bool(duplicate)})
        ciphertext = security.aes_gcm_encrypt(session["send_key"], nonce, payload, aad)
        send_frame(conn, {"type": "message_ack", "transport_id": transport_id,
                          "nonce": security.b64e(nonce), "ciphertext": security.b64e(ciphertext)})

    def _receive_offer(self, conn, frame, hello, device, peer_addr, sender_name, sender_device) -> bool:
        db = get_db()
        user = self.current_user
        filename = safe_filename(frame.get("filename") or "received_file")
        try:
            size = int(frame.get("size") or 0)
        except Exception:
            size = 0
        sha_expected = str(frame.get("sha256") or "").lower()
        note = str(frame.get("note") or "")[:500]
        transfer_token = str(frame.get("transfer_token") or "")[:80]
        if not transfer_token:
            send_frame(conn, {"type": "reject", "reason": "Transfer identity is missing. Update both FileShare installations."})
            return True
        prior_transfer = db.one("SELECT id FROM transfers WHERE user_id=? AND direction='Incoming' AND transfer_token=?",
                                (user["id"], transfer_token))
        if prior_transfer:
            send_frame(conn, {"type": "reject", "reason": "This transfer offer was already recorded."})
            return True
        if size <= 0 or size > 4 * 1024 * 1024 * 1024:
            send_frame(conn, {"type": "reject", "reason": "Invalid file size."})
            return True
        tid = db.execute(
            "INSERT INTO transfers(user_id,filename,direction,peer_device_id,peer_name,peer_device,peer_address,size_bytes,"
            "sha256,status,progress,note,transfer_token,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (user["id"], filename, "Incoming", device["id"] if device else None, sender_name, sender_device,
             peer_addr, size, sha_expected, "Waiting for Acceptance", 0, note, transfer_token, now_str(), now_str()),
        )
        cid = services.get_or_create_conversation(
            user["id"], device["id"] if device else None, kind="transfer", transfer_id=tid,
            transfer_token=transfer_token,
            title=f"{filename} · {sender_name}")
        db.execute("UPDATE transfers SET conversation_id=? WHERE id=?", (cid, tid))
        offer_key = uuid.uuid4().hex[:12]
        pending = {"event": threading.Event(), "accepted": False, "transfer_id": tid}
        with self._pending_lock:
            self._pending_offers[offer_key] = pending
        self.transfer_updated.emit(tid)
        self.incoming_offer.emit({
            "offer_key": offer_key,
            "transfer_id": tid,
            "filename": filename,
            "size": size,
            "sha256": sha_expected,
            "sender_name": sender_name,
            "sender_device": sender_device,
            "note": note,
            "peer_address": peer_addr,
        })
        pending["event"].wait(OFFER_TIMEOUT)
        with self._pending_lock:
            self._pending_offers.pop(offer_key, None)
        if not pending["accepted"]:
            db.execute(
                "UPDATE transfers SET status='Cancelled', error=?, progress=0, updated_at=? WHERE id=?",
                ("Rejected by recipient" if pending.get("answered") else "Offer timed out", now_str(), tid),
            )
            self.transfer_updated.emit(tid)
            try:
                send_frame(conn, {"type": "reject", "reason": "The recipient declined the transfer."})
            except Exception:
                pass
            return True

        db.execute("UPDATE transfers SET status='Transferring', progress=0, updated_at=? WHERE id=?", (now_str(), tid))
        self.transfer_updated.emit(tid)
        send_frame(conn, {"type": "accept"})

        staging = STAGING_DIR / f"{uuid.uuid4().hex}_{filename}"
        received = 0
        hasher = hashlib.sha256()
        last_emit = time.time()
        try:
            conn.settimeout(120)
            with open(staging, "wb") as fh:
                while received < size:
                    block = conn.recv(min(CHUNK, size - received))
                    if not block:
                        raise ConnectionError("Sender closed the connection before the file finished.")
                    fh.write(block)
                    hasher.update(block)
                    received += len(block)
                    if time.time() - last_emit > 0.35:
                        pct = round(received * 100.0 / size, 1)
                        db.execute("UPDATE transfers SET progress=?, updated_at=? WHERE id=?", (pct, now_str(), tid))
                        self.transfer_updated.emit(tid)
                        last_emit = time.time()
        except Exception as exc:
            try:
                staging.unlink(missing_ok=True)
            except Exception:
                pass
            db.execute(
                "UPDATE transfers SET status='Failed', error=?, updated_at=? WHERE id=?",
                (f"Receive failed: {exc}", now_str(), tid),
            )
            self.transfer_updated.emit(tid)
            try:
                send_frame(conn, {"type": "result", "ok": False, "reason": "Receiving computer lost the connection."})
            except Exception:
                pass
            return False

        actual_sha = hasher.hexdigest()
        integrity = "Checksum Matched" if (not sha_expected or actual_sha == sha_expected) else "Checksum Mismatch"
        if integrity != "Checksum Matched":
            staging.unlink(missing_ok=True)
            db.execute(
                "UPDATE transfers SET status='Failed', error=?, progress=0, updated_at=? WHERE id=?",
                ("SHA-256 integrity verification failed; file discarded.", now_str(), tid),
            )
            services.record_inspection(user["id"], filename, sender_device, actual_sha, "Checksum Mismatch",
                                       "Threat Detected — Blocked and Quarantined",
                                       "SHA-256 checksum did not match the sender's value. File was discarded.", "")
            services.audit(sender_name, "Integrity verification failed",
                           f"{filename}: SHA-256 checksum mismatch; file discarded.", "Security Actions", "Critical")
            services.notify(user["id"], "Security Alert", "File blocked: integrity check failed",
                            f"{filename} did not match its SHA-256 checksum and was discarded.")
            self.transfer_updated.emit(tid)
            self.notification_added.emit()
            try:
                send_frame(conn, {"type": "result", "ok": False, "reason": "Recipient integrity check failed."})
            except Exception:
                pass
            return True

        # Mandatory recipient-side Defender inspection.
        db.execute("UPDATE transfers SET progress=99, updated_at=? WHERE id=?", (now_str(), tid))
        self.transfer_updated.emit(tid)
        scan = security.scan_file(staging)
        download_dir = Path(services.user_setting(user["id"], "download_folder", str(Path.home() / "Downloads")))
        try:
            download_dir.mkdir(parents=True, exist_ok=True)
        except Exception:
            download_dir = Path.home() / "Downloads"

        if scan["result"] == "threat":
            threat = scan.get("threat_name") or "Threat detected by Microsoft Defender"
            qpath = unique_path(QUARANTINE_DIR, filename + ".quarantine")
            try:
                shutil.move(str(staging), str(qpath))
            except Exception:
                qpath = staging
            db.execute("INSERT INTO quarantine(filename,threat_name,path,created_at) VALUES(?,?,?,?)",
                       (filename, threat, str(qpath), now_str()))
            services.record_inspection(user["id"], filename, sender_device, actual_sha, integrity,
                                       "Threat Detected — Blocked and Quarantined", scan["detail"], str(qpath))
            db.execute(
                "UPDATE transfers SET status='Failed', progress=0, error=?, updated_at=?, completed_at=? WHERE id=?",
                (f"Blocked by Microsoft Defender: {threat}", now_str(), now_str(), tid),
            )
            services.audit("Defender Engine", "Threat Detected — Blocked and Quarantined",
                           f"{filename} from {sender_device} — {threat}", "Security Actions", "Critical")
            services.notify(user["id"], "Security Alert", f"Threat blocked: {filename}",
                            f"Microsoft Defender flagged {threat}. The file was quarantined and was not saved to Downloads.")
            self.transfer_updated.emit(tid)
            self.notification_added.emit()
            try:
                send_frame(conn, {"type": "result", "ok": False, "reason": "Blocked by recipient's Microsoft Defender inspection."})
            except Exception:
                pass
            return True

        dest = unique_path(download_dir, filename)
        try:
            shutil.move(str(staging), str(dest))
        except Exception as exc:
            db.execute(
                "UPDATE transfers SET status='Failed', error=?, updated_at=? WHERE id=?",
                (f"Could not save received file: {exc}", now_str(), tid),
            )
            self.transfer_updated.emit(tid)
            send_frame(conn, {"type": "result", "ok": False, "reason": "Recipient could not save the file."})
            return True

        if scan["result"] == "clean":
            result_text = "No Threats Detected"
            detail = scan["detail"]
            severity = "Success"
            services.notify(user["id"], "File Transfer", f"Transfer complete: {filename}",
                            f"Received from {sender_name}, inspected by Microsoft Defender and saved to {dest.parent}.")
        else:
            result_text = "Unverified — Inspection Incomplete"
            detail = scan.get("detail") or "Defender inspection did not complete."
            severity = "Warning"
            services.notify(user["id"], "Security Alert", f"File received but remains unverified: {filename}",
                            f"Received from {sender_name}. Defender inspection did not complete; review before opening.")
        services.record_inspection(user["id"], filename, sender_device, actual_sha, integrity,
                                   result_text, detail, str(dest))
        db.execute(
            "UPDATE transfers SET status='Completed', progress=100, saved_path=?, error='', updated_at=?, completed_at=? WHERE id=?",
            (str(dest), now_str(), now_str(), tid),
        )
        services.audit("Transfer Service",
                       "Integrity & Scan Passed" if scan["result"] == "clean" else "Inspection Incomplete",
                       f"{filename} from {sender_device} · SHA-256 {integrity.lower()} · {result_text}",
                       "Security Actions", severity)
        self.transfer_updated.emit(tid)
        self.incoming_file.emit(tid)
        self.notification_added.emit()
        try:
            send_frame(conn, {"type": "result", "ok": True, "inspection": result_text})
        except Exception:
            pass
        return True

    # --------------------------------------------------- recipient response
    def respond_offer(self, offer_key: str, accepted: bool) -> None:
        with self._pending_lock:
            pending = self._pending_offers.get(offer_key)
        if not pending:
            return
        pending["accepted"] = bool(accepted)
        pending["answered"] = True
        pending["event"].set()

    # ------------------------------------------------------- outgoing files
    def send_file(self, transfer_id: int, address: str) -> None:
        threading.Thread(target=self._send_file_worker, args=(transfer_id, address),
                         name=f"FileShare-Send-{transfer_id}", daemon=True).start()

    def _update_transfer(self, tid: int, **fields) -> None:
        fields["updated_at"] = now_str()
        cols = ", ".join(f"{k}=?" for k in fields)
        get_db().execute(f"UPDATE transfers SET {cols} WHERE id=?", (*fields.values(), tid))
        self.transfer_updated.emit(tid)

    def _send_file_worker(self, tid: int, address: str) -> None:
        db = get_db()
        transfer = db.one("SELECT * FROM transfers WHERE id=?", (tid,))
        if not transfer:
            return
        user = self.current_user
        if not user:
            return
        path = Path(transfer["source_path"])
        if not path.is_file():
            self._update_transfer(tid, status="Failed", error="The selected file no longer exists.", progress=0)
            return
        ctl = {"pause": threading.Event(), "cancel": False, "sock": None}
        ctl["pause"].set()
        self._controls[tid] = ctl
        conn = None
        try:
            self._update_transfer(tid, status="Connecting", error="", progress=0, speed="")
            conn, reply = self._connect_and_hello(address)
            ctl["sock"] = conn
            remote_device = services.device_by_address(address)
            if remote_device:
                db.execute("UPDATE devices SET online=1, last_seen=? WHERE id=?", (now_str(), remote_device["id"]))
                self.device_updated.emit(remote_device["id"])

            self._update_transfer(tid, status="Waiting for Acceptance")
            transfer_token = transfer.get("transfer_token") or uuid.uuid4().hex
            if not transfer.get("transfer_token"):
                db.execute("UPDATE transfers SET transfer_token=? WHERE id=?", (transfer_token, tid))
                if transfer.get("conversation_id"):
                    db.execute("UPDATE conversations SET transfer_token=? WHERE id=? AND transfer_token=''",
                               (transfer_token, transfer["conversation_id"]))
            send_frame(conn, {
                "type": "offer",
                "filename": transfer["filename"],
                "size": transfer["size_bytes"],
                "sha256": transfer["sha256"],
                "note": transfer["note"],
                "sender_name": user["name"],
                "sender_device": services.local_device_name(),
                "transfer_id": tid,
                "transfer_token": transfer_token,
            })
            conn.settimeout(150)
            decision = recv_frame(conn)
            if decision.get("type") != "accept":
                reason = decision.get("reason") or "The recipient declined the transfer."
                raise PermissionError(reason)

            self._update_transfer(tid, status="Transferring", speed="")
            conn.settimeout(120)
            sent = 0
            total = path.stat().st_size
            started = time.time()
            last_write = 0.0
            with open(path, "rb") as fh:
                while sent < total:
                    if ctl["cancel"]:
                        raise InterruptedError("Cancelled by sender")
                    if not ctl["pause"].is_set():
                        self._update_transfer(tid, status="Paused")
                        while not ctl["pause"].is_set():
                            if ctl["cancel"]:
                                raise InterruptedError("Cancelled by sender")
                            time.sleep(0.15)
                        self._update_transfer(tid, status="Transferring")
                    block = fh.read(CHUNK)
                    if not block:
                        break
                    conn.sendall(block)
                    sent += len(block)
                    now = time.time()
                    if now - last_write >= 0.25 or sent >= total:
                        elapsed = max(0.05, now - started)
                        speed = sent / elapsed
                        db.execute(
                            "UPDATE transfers SET progress=?, speed=?, updated_at=? WHERE id=?",
                            (round(sent * 100.0 / max(1, total), 1), f"{services.fmt_size(speed)}/s", now_str(), tid),
                        )
                        self.transfer_updated.emit(tid)
                        last_write = now
            if ctl["cancel"]:
                raise InterruptedError("Cancelled by sender")
            db.execute("UPDATE transfers SET progress=?, speed=?, updated_at=? WHERE id=?",
                       (100 if total else 100, "", now_str(), tid))
            self.transfer_updated.emit(tid)
            conn.settimeout(300)
            result = recv_frame(conn)
            if result.get("type") == "result" and result.get("ok"):
                db.execute(
                    "UPDATE transfers SET status='Completed', progress=100, speed='', error='', updated_at=?, completed_at=? WHERE id=?",
                    (now_str(), now_str(), tid),
                )
                services.audit(user["email"], "File delivered over Bluetooth",
                               f"{transfer['filename']} delivered to {transfer['peer_device'] or transfer['peer_name']}",
                               "Transfers", "Success")
                peer = remote_device or {}
                services.notify(user["id"], "File Transfer", f"Transfer complete: {transfer['filename']}",
                                f"Delivered to {transfer['peer_name']} ({transfer['peer_device']}).")
                self.notification_added.emit()
            else:
                reason = result.get("reason") or "The recipient could not accept the file."
                db.execute(
                    "UPDATE transfers SET status='Failed', error=?, speed='', updated_at=? WHERE id=?",
                    (reason, now_str(), tid),
                )
                services.notify(user["id"], "File Transfer", f"Transfer failed: {transfer['filename']}",
                                f"{transfer['peer_name']}: {reason}")
                self.notification_added.emit()
            self.transfer_updated.emit(tid)
        except InterruptedError:
            db.execute(
                "UPDATE transfers SET status='Cancelled', error=?, speed='', updated_at=? WHERE id=?",
                ("Cancelled by sender", now_str(), tid),
            )
            services.notify(user["id"], "File Transfer", f"Transfer cancelled: {transfer['filename']}",
                            f"The transfer to {transfer['peer_name']} was cancelled.")
            self.transfer_updated.emit(tid)
            self.notification_added.emit()
        except Exception as exc:
            if ctl["cancel"]:
                db.execute(
                    "UPDATE transfers SET status='Cancelled', error=?, speed='', updated_at=? WHERE id=?",
                    ("Cancelled by sender", now_str(), tid),
                )
            else:
                msg = friendly_connect_error(exc, transfer["peer_device"] or transfer["peer_name"])
                db.execute(
                    "UPDATE transfers SET status='Failed', error=?, speed='', updated_at=? WHERE id=?",
                    (msg, now_str(), tid),
                )
                services.notify(user["id"], "File Transfer", f"Transfer failed: {transfer['filename']}",
                                f"{transfer['peer_name']}: {msg}")
                self.notification_added.emit()
            self.transfer_updated.emit(tid)
        finally:
            self._controls.pop(tid, None)
            if conn:
                try:
                    send_frame(conn, {"type": "bye"})
                except Exception:
                    pass
                try:
                    conn.close()
                except Exception:
                    pass

    def is_live(self, tid: int) -> bool:
        return tid in self._controls

    def pause_transfer(self, tid: int) -> None:
        ctl = self._controls.get(tid)
        if ctl and not ctl["cancel"]:
            ctl["pause"].clear()

    def resume_transfer(self, tid: int) -> None:
        ctl = self._controls.get(tid)
        if ctl and not ctl["cancel"]:
            ctl["pause"].set()

    def cancel_transfer(self, tid: int) -> None:
        ctl = self._controls.get(tid)
        if ctl:
            ctl["cancel"] = True
            ctl["pause"].set()
            sock = ctl.get("sock")
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
        else:
            get_db().execute(
                "UPDATE transfers SET status='Cancelled', error=?, updated_at=? WHERE id=? AND status IN "
                "('Connecting','Waiting for Acceptance','Transferring','Paused','Queued')",
                ("Cancelled by sender", now_str(), tid),
            )
            self.transfer_updated.emit(tid)

    # ---------------------------------------------------- outgoing messages
    def send_message(self, message_id: int, address: str) -> None:
        msg = get_db().one("SELECT peer_device_id,peer_address FROM messages WHERE id=?", (message_id,))
        if not msg:
            return
        peer_key = str(msg.get("peer_device_id") or msg.get("peer_address") or address)
        with self._message_queue_lock:
            pending = self._message_queues.setdefault(peer_key, deque())
            if message_id not in pending:
                pending.append(message_id)
            if peer_key in self._active_message_queues:
                return
            self._active_message_queues.add(peer_key)
        threading.Thread(target=self._drain_message_queue, args=(peer_key, address),
                         name=f"FileShare-MsgQueue-{peer_key}", daemon=True).start()

    def _drain_message_queue(self, peer_key: str, address: str) -> None:
        while True:
            with self._message_queue_lock:
                pending = self._message_queues.get(peer_key)
                if not pending:
                    self._active_message_queues.discard(peer_key)
                    self._message_queues.pop(peer_key, None)
                    return
                message_id = pending.popleft()
            self._send_message_once(message_id, address)

    def _send_message_once(self, message_id: int, address: str) -> None:
        db = get_db()
        msg = db.one("SELECT * FROM messages WHERE id=?", (message_id,))
        user = self.current_user
        try:
            if not msg or not user or msg["status"] == "Delivered" or not address:
                return
            conn = None
            peer_id = msg.get("peer_device_id")
            try:
                conn, ack = self._connect_and_hello(address)
                session = ack["_session"]
                sender_identity = device_identity.ensure_local_identity(db)["identity_id"]
                transport_id = msg.get("transport_id") or f"{sender_identity}:{uuid.uuid4().hex}"
                db.execute("UPDATE messages SET sender_device_identity=?,transport_id=? WHERE id=?",
                           (sender_identity, transport_id, message_id))
                nonce = os.urandom(12)
                transfer = db.one("SELECT transfer_token FROM conversations WHERE id=? AND owner_user_id=? "
                                  "AND kind='transfer'", (msg.get("conversation_id"), user["id"]))
                payload = security.canonical_json({"body": msg["body"], "created_at": msg["created_at"],
                                                   "sender_name": user["name"],
                                                   "transfer_token": (transfer or {}).get("transfer_token", "")})
                aad = f"{sender_identity}\0{transport_id}".encode("utf-8")
                ciphertext = security.aes_gcm_encrypt(session["send_key"], nonce, payload, aad)
                send_frame(conn, {
                    "type": "message",
                    "transport_id": transport_id,
                    "sender_device_identity": sender_identity,
                    "nonce": security.b64e(nonce),
                    "ciphertext": security.b64e(ciphertext),
                })
                reply = recv_frame(conn)
                ack_ok = False
                if reply.get("type") == "message_ack" and reply.get("transport_id") == transport_id:
                    try:
                        ack_aad = f"message-ack\0{transport_id}".encode("utf-8")
                        ack_payload = json.loads(security.aes_gcm_decrypt(
                            session["receive_key"], security.b64d(reply["nonce"]),
                            security.b64d(reply["ciphertext"]), ack_aad).decode("utf-8"))
                        ack_ok = ack_payload.get("transport_id") == transport_id and ack_payload.get("ok") is True
                    except Exception:
                        ack_ok = False
                if ack_ok:
                    db.execute("UPDATE messages SET status='Delivered', delivered_at=? WHERE id=?",
                               (now_str(), message_id))
                    dev = services.device_by_address(address)
                    if dev:
                        db.execute("UPDATE devices SET online=1, last_seen=? WHERE id=?", (now_str(), dev["id"]))
                        self.device_updated.emit(dev["id"])
                else:
                    db.execute("UPDATE messages SET status='Queued' WHERE id=?", (message_id,))
            except Exception:
                db.execute("UPDATE messages SET status='Queued' WHERE id=?", (message_id,))
                if peer_id:
                    db.execute("UPDATE devices SET online=0 WHERE id=?", (peer_id,))
                    self.device_updated.emit(peer_id)
            finally:
                if conn:
                    try:
                        conn.close()
                    except Exception:
                        pass
            self.message_updated.emit(message_id)
        finally:
            pass

    def retry_queued_messages(self, user_id: int) -> None:
        """Retry queued messages for contacts currently known to be online."""
        if not self.available:
            return
        rows = get_db().query(
            "SELECT m.id, COALESCE(NULLIF(m.peer_address, ''), d.address, '') AS address, "
            "m.peer_device_id, d.online AS dev_online "
            "FROM messages m LEFT JOIN devices d ON d.id=m.peer_device_id "
            "WHERE m.user_id=? AND m.status='Queued' ORDER BY m.id ASC", (user_id,),
        )
        for row in rows:
            # Messages without a device row (manual peer) are attempted directly;
            # messages tied to a contact wait until that contact is marked online.
            if row["peer_device_id"] is not None and not row.get("dev_online"):
                continue
            if row["address"]:
                self.send_message(row["id"], row["address"])

    # ------------------------------------------------------------- ping
    def ping_device(self, device_id: int) -> None:
        threading.Thread(target=self._ping_worker, args=(device_id,), daemon=True).start()

    def _ping_worker(self, device_id: int) -> None:
        db = get_db()
        dev = db.one("SELECT * FROM devices WHERE id=?", (device_id,))
        if not dev or not dev.get("address"):
            self.ping_result.emit(device_id, False, "This device has no Bluetooth address yet. Discover or add it first.")
            return
        conn = None
        try:
            conn, _ = self._connect_and_hello(dev["address"])
            db.execute("UPDATE devices SET online=1, last_seen=? WHERE id=?", (now_str(), device_id))
            self.device_updated.emit(device_id)
            self.ping_result.emit(device_id, True, f"{dev['name']} is reachable over Bluetooth.")
        except Exception as exc:
            db.execute("UPDATE devices SET online=0 WHERE id=?", (device_id,))
            self.device_updated.emit(device_id)
            self.ping_result.emit(device_id, False, friendly_connect_error(exc, dev["name"]))
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    # -------------------------------------------------------- discovery
    def discover(self, inspect_only: bool = False) -> None:
        def work():
            devices = discover_bluetooth_devices(inspect_only=inspect_only)
            self.discovery_finished.emit(devices)
        threading.Thread(target=work, name="FileShare-BT-Discovery", daemon=True).start()
