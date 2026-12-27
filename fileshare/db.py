"""Local SQLite storage backed by SQLAlchemy's engine/pool and Alembic migrations.

One database file lives on each computer (``~/.bluetooth_desktop_fileshare/fileshare.db``
by default). The DB class keeps the simple parameterised SQL facade used by the
rest of the application (``query``/``one``/``execute``/``scalar``) while SQLAlchemy
manages connections, pooling and transactions. All writes pass through
``DatabaseWriteManager`` so SQLite's single-writer constraint is coordinated
instead of producing random "database is locked" failures.
"""
from __future__ import annotations

import datetime as _dt
import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.exc import SQLAlchemyError

from .config import APP_DIR, DB_PATH, computer_name
from .security import hash_password
from .workload import DatabaseWriteManager, ResourceManager


def now_str(offset_minutes: float = 0) -> str:
    t = _dt.datetime.now() + _dt.timedelta(minutes=offset_minutes)
    return t.strftime("%Y-%m-%d %H:%M:%S")


def parse_time(value: str) -> _dt.datetime:
    try:
        return _dt.datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return _dt.datetime.now()


def human_time(value: str, with_time: bool = True) -> str:
    if not value:
        return "—"
    try:
        dt = parse_time(value)
    except Exception:
        return value
    if with_time:
        return dt.strftime("%b %d, %Y · %I:%M %p").replace(" 0", " ")
    return dt.strftime("%b %d, %Y")


class DB:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else DB_PATH
        self._lock = threading.RLock()
        self.writes = DatabaseWriteManager()
        self.resources = ResourceManager()
        self._engine = None
        self._initialized = False
        self._migrated = False
        self._engine_ready = False

    # ------------------------------------------------------------- engine
    def _ensure_engine(self):
        with self._lock:
            if self._engine is None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                url = f"sqlite:///{self.path.as_posix()}"
                engine = create_engine(
                    url, future=True, pool_pre_ping=True,
                    connect_args={"timeout": 20, "check_same_thread": False},
                )

                @event.listens_for(engine, "connect")
                def _pragmas(dbapi_conn, _record):  # pragma: no cover - driver hook
                    cur = dbapi_conn.cursor()
                    try:
                        cur.execute("PRAGMA journal_mode=WAL")
                        cur.execute("PRAGMA foreign_keys=ON")
                        cur.execute("PRAGMA busy_timeout=15000")
                    finally:
                        cur.close()

                self._engine = engine
            return self._engine

    def connect(self) -> sqlite3.Connection:
        """Raw sqlite3 connection (diagnostics and legacy tooling only)."""
        conn = sqlite3.connect(str(self.path), timeout=20)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=15000")
        return conn

    def dispose(self) -> None:
        with self._lock:
            if self._engine is not None:
                try:
                    self._engine.dispose()
                except Exception:
                    pass
                self._engine = None
                self._engine_ready = False

    # ------------------------------------------------------- data access
    def query(self, sql: str, params: tuple | list = ()) -> list[dict]:
        engine = self._ensure_engine()
        with self._lock, engine.connect() as conn:
            rows = conn.exec_driver_sql(sql, tuple(params)).fetchall()
            return [dict(r._mapping) for r in rows]

    def one(self, sql: str, params: tuple | list = ()) -> dict | None:
        engine = self._ensure_engine()
        with self._lock, engine.connect() as conn:
            row = conn.exec_driver_sql(sql, tuple(params)).fetchone()
            return dict(row._mapping) if row else None

    def scalar(self, sql: str, params: tuple | list = (), default=None):
        row = self.one(sql, params)
        if not row:
            return default
        vals = list(row.values())
        return vals[0] if vals else default

    def execute(self, sql: str, params: tuple | list = ()) -> int:
        engine = self._ensure_engine()

        def _write():
            with engine.begin() as conn:
                cur = conn.exec_driver_sql(sql, tuple(params))
                try:
                    return int(cur.lastrowid or 0)
                except Exception:
                    return 0

        try:
            return self.writes.run(_write)
        except SQLAlchemyError as exc:
            raise exc

    @contextmanager
    def write_transaction(self):
        """Short coordinated transaction on one connection (holds the writer lock)."""
        engine = self._ensure_engine()
        with self.writes.locked(), engine.begin() as conn:
            yield conn

    # ------------------------------------------------------------- schema
    def init(self, seed: bool = True) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self._migrated:
            from .database import run_migrations
            run_migrations(self.path)
            self._migrated = True
            self._engine_ready = True
        if self.scalar("SELECT COUNT(*) FROM users", default=0) == 0:
            self._seed_base()
            if seed:
                self._seed_sample()
        if seed:
            try:
                from . import device_identity
                device_identity.ensure_local_identity(self)
            except Exception:
                pass
        self._initialized = True

    def schema_version(self) -> str:
        try:
            return str(self.scalar("SELECT version_num FROM alembic_version", default="") or "")
        except Exception:
            return ""

    # ------------------------------------------------------------------ seed
    def _seed_base(self) -> None:
        from .config import ADMIN_EMAIL, ADMIN_PASSWORD

        def add_user(name, username, email, password, role, title, status, comp, created):
            salt, digest = hash_password(password)
            return self.execute(
                "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,computer_name,created_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)",
                (name, username, email, digest, salt, role, title, status, comp, created),
            )

        add_user("Alex Rivera", "alex.rivera", ADMIN_EMAIL, ADMIN_PASSWORD,
                 "Administrator", "Primary Administrator", "Active", "ADMIN-CORE-01", now_str(-60 * 24 * 24))
        self.set_app_setting("computer_name", computer_name())
        self.set_app_setting("safe_mode", "0")
        self.set_app_setting("device_id", f"BT-{abs(hash(computer_name())) % 0xFFFFFF:06X}")

    def _seed_sample(self) -> None:
        from .config import DEMO_USER_EMAIL, DEMO_USER_PASSWORD

        has_demo = self.one("SELECT id FROM users WHERE email=?", (DEMO_USER_EMAIL,))
        if has_demo:
            return
        salt, digest = hash_password(DEMO_USER_PASSWORD)
        john = self.execute(
            "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,computer_name,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("John Doe", "john.doe", DEMO_USER_EMAIL, digest, salt, "Regular User", "", "Active",
             "WS-JOHN-01", now_str(-60 * 24 * 18)),
        )
        sarah = self.execute(
            "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,computer_name,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("Sarah Jenkins", "sarah.jenkins", "sarah.jenkins@fileshare.local", digest, salt,
             "Regular User", "", "Active", "OFFICE-SARAH-PC", now_str(-60 * 24 * 30)),
        )
        marcus = self.execute(
            "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,computer_name,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("Marcus Vance", "marcus.vance", "marcus.vance@fileshare.local", digest, salt,
             "Regular User", "", "Active", "STUDIO-MARCUS-W11", now_str(-60 * 24 * 25)),
        )
        priya = self.execute(
            "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,computer_name,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("Priya Nair", "priya.nair", "priya.nair@fileshare.local", digest, salt,
             "Regular User", "", "Active", "LAB-PRIYA-WS", now_str(-60 * 24 * 22)),
        )
        elena = self.execute(
            "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,computer_name,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("Elena Rostova", "elena.rostova", "elena.rostova@fileshare.local", digest, salt,
             "Regular User", "", "Pending", "GUEST-ELENA-LT", now_str(-120)),
        )
        david = self.execute(
            "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,computer_name,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("David Chen", "david.chen", "david.chen@fileshare.local", digest, salt,
             "Regular User", "", "Pending", "DESK-DAVID-PC", now_str(-60)),
        )

        def add_device(user_id, name, owner, role, address, device_id, trusted, authorized,
                       online, last_seen, notes):
            return self.execute(
                "INSERT INTO devices(user_id,name,owner_name,role,address,device_id,trusted,authorized,online,last_seen,notes,created_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (user_id, name, owner, role, address, device_id, trusted, authorized, online,
                 last_seen, notes, now_str(-60 * 24 * 20)),
            )

        dev_sarah = add_device(sarah, "OFFICE-SARAH-PC", "Sarah Jenkins", "Regular User",
                               "4A:8F:2C:19:E0:71", "BT-4A8F2C19E071", 1, 1, 1,
                               now_str(-8), "Trusted workstation. Encrypted RFCOMM channel available.")
        dev_marcus = add_device(marcus, "STUDIO-MARCUS-W11", "Marcus Vance", "Regular User",
                                "11:2B:66:91:D4:07", "BT-112B6691D407", 1, 1, 1,
                                now_str(-24), "Trusted workstation for design reviews.")
        dev_priya = add_device(priya, "LAB-PRIYA-WS", "Priya Nair", "Regular User",
                               "7E:04:55:9A:33:BC", "BT-7E04559A33BC", 1, 1, 0,
                               now_str(-60 * 26), "Trusted workstation currently out of Bluetooth range.")
        add_device(david, "DESK-DAVID-PC", "David Chen", "Regular User",
                   "5C:33:81:2F:A0:E6", "BT-5C33812FA0E6", 0, 0, 0, "", "Awaiting administrator admission.")
        dev_elena = add_device(elena, "GUEST-ELENA-LT", "Elena Rostova", "Regular User",
                               "D2:61:8E:03:F1:49", "BT-D2618E03F149", 0, 0, 1,
                               now_str(-12), "Nearby Bluetooth signal only. Not network authorized.")
        add_device(1, "ADMIN-CORE-01", "Alex Rivera", "Administrator",
                   "9C:12:7B:44:A1:08", "BT-9C127B44A108", 1, 1, 0, now_str(-180),
                   "Primary Administrator workstation.")
        dev_contractor = add_device(None, "WS-CONTRACTOR-09", "Contractor Device", "Regular User",
                                    "8B:41:09:CC:72:1A", "BT-8B4109CC721A", 1, 1, 0, now_str(-240),
                                    "Project contractor workstation. Revocation requested after offboarding.")

        def add_transfer(filename, direction, peer_id, peer_name, peer_device, size, status,
                         progress, speed, error, created, saved="", note=""):
            ts = now_str(created)
            transfer_token = uuid.uuid4().hex
            tid = self.execute(
                "INSERT INTO transfers(user_id,filename,direction,peer_device_id,peer_name,peer_device,size_bytes,"
                "status,progress,speed,error,note,source_path,saved_path,transfer_token,created_at,updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (john, filename, direction, peer_id, peer_name, peer_device, size, status,
                 progress, speed, error, note, "", saved, transfer_token, ts, ts),
            )
            cid = self.execute(
                "INSERT INTO conversations(owner_user_id,peer_user_id,peer_device_id,kind,transfer_id,transfer_token,title,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (john, self.scalar("SELECT user_id FROM devices WHERE id=?", (peer_id,)) if peer_id else None,
                 peer_id, "transfer", tid, transfer_token, f"{filename} · {peer_name}", ts, ts),
            )
            self.execute("UPDATE transfers SET conversation_id=? WHERE id=?", (cid, tid))

        add_transfer("Q4_Budget_Review.pdf", "Outgoing", dev_sarah, "Sarah Jenkins", "OFFICE-SARAH-PC",
                     2_516_582, "Waiting for Acceptance", 0, "", "", -15, note="Please review before Friday.")
        add_transfer("Project_Brief_2027.docx", "Outgoing", dev_marcus, "Marcus Vance", "STUDIO-MARCUS-W11",
                     1_258_291, "Connecting", 0, "", "", -16)
        add_transfer("Hardware_Specs_v4.zip", "Outgoing", dev_sarah, "Sarah Jenkins", "OFFICE-SARAH-PC",
                     19_293_798, "Transferring", 74, "1.8 MB/s", "", -18)
        add_transfer("Design_Mockups_Final.fig", "Outgoing", dev_marcus, "Marcus Vance", "STUDIO-MARCUS-W11",
                     10_276_452, "Paused", 42, "", "", -100)
        add_transfer("Client_Brief_v2.pdf", "Outgoing", dev_sarah, "Sarah Jenkins", "OFFICE-SARAH-PC",
                     3_984_588, "Completed", 100, "", "", -60 * 26)
        add_transfer("Training_Video_Intro.mp4", "Outgoing", dev_priya, "Priya Nair", "LAB-PRIYA-WS",
                     48_234_496, "Failed", 18, "", "Device went out of Bluetooth range", -60 * 30)
        add_transfer("Draft_Schedule.xlsx", "Outgoing", None, "David Chen", "DESK-DAVID-PC",
                     327_680, "Cancelled", 0, "", "Cancelled by sender", -60 * 50)
        add_transfer("Q4_Budget_Summary.xlsx", "Incoming", dev_sarah, "Sarah Jenkins", "OFFICE-SARAH-PC",
                     1_468_006, "Completed", 100, "", "", -10,
                     saved=str(Path.home() / "Downloads" / "Q4_Budget_Summary.xlsx"))

        def add_inspection(filename, source, integrity, result, detail, when, path=""):
            self.execute(
                "INSERT INTO inspections(user_id,filename,source_device,sha256,integrity,result,detail,inspected_at,file_path)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (john, filename, source, "sha256-recorded", integrity, result, detail, now_str(when), path),
            )

        add_inspection("Contract_Amendment_Signed.pdf", "OFFICE-SARAH-PC", "Checksum Matched",
                       "No Threats Detected",
                       "Defender inspection finished: No Threats Detected.", -60 * 2)
        add_inspection("Archive_PasswordProtected.7z", "DESIGN-MAC-04", "Checksum Matched",
                       "Unverified — Inspection Incomplete",
                       "Encrypted archive could not be unpacked by Defender; file remains unverified.", -60 * 3)
        add_inspection("Invoice_Macro_2026.xlsm", "WS-FINANCE-03", "Checksum Matched",
                       "Threat Detected — Blocked and Quarantined",
                       "TrojanDownloader:O97M/Donoff detected during mandatory pre-delivery inspection.", -60 * 24)
        self.execute(
            "INSERT INTO quarantine(filename,threat_name,path,created_at) VALUES(?,?,?,?)",
            ("Invoice_Macro_2026.xlsm", "TrojanDownloader:O97M/Donoff", "", now_str(-60 * 24)),
        )

        def add_message(peer_dev, peer_name, direction, body, status, when, read=1):
            peer_user = self.scalar("SELECT user_id FROM devices WHERE id=?", (peer_dev,)) if peer_dev else None
            conv = self.one("SELECT id FROM conversations WHERE owner_user_id=? AND peer_device_id=? AND kind='direct'",
                            (john, peer_dev)) if peer_dev else None
            if not conv:
                conv_id = self.execute(
                    "INSERT INTO conversations(owner_user_id,peer_user_id,peer_device_id,kind,title,created_at,updated_at) "
                    "VALUES(?,?,?,'direct',?,?,?)",
                    (john, peer_user, peer_dev, peer_name, now_str(when), now_str(when)))
            else:
                conv_id = conv["id"]
            self.execute(
                "INSERT INTO messages(user_id,peer_device_id,conversation_id,sender_user_id,recipient_user_id,peer_name,peer_address,direction,body,status,read,created_at,delivered_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (john, peer_dev, conv_id, peer_user if direction == "in" else john,
                 john if direction == "in" else peer_user, peer_name, "", direction, body, status, read,
                 now_str(when), now_str(when) if status == "Delivered" else ""),
            )
            self.execute("UPDATE conversations SET updated_at=? WHERE id=?", (now_str(when), conv_id))

        add_message(dev_sarah, "Sarah Jenkins", "in",
                    "Hi John, are you ready to send over the Q4 budget spreadsheet over Bluetooth?",
                    "Received", -90)
        add_message(dev_sarah, "Sarah Jenkins", "out",
                    "Yes! Just queued Q4_Budget_Review.pdf from my Files tab. Accept the prompt on OFFICE-SARAH-PC when it pops up.",
                    "Delivered", -86)
        add_message(dev_sarah, "Sarah Jenkins", "in",
                    "Got the Q4 budget file, thanks! I’ll review the totals and send notes back shortly.",
                    "Received", -40, read=0)
        add_message(dev_marcus, "Marcus Vance", "in",
                    "Sent over the updated project slides—let me know if they opened.",
                    "Received", -120, read=0)
        add_message(dev_priya, "Priya Nair", "out",
                    "Can you share the training video once you are back online?",
                    "Queued", -60 * 26)

        def add_notification(uid, category, title, body, read, when):
            self.execute(
                "INSERT INTO notifications(user_id,category,title,body,read,created_at) VALUES(?,?,?,?,?,?)",
                (uid, category, title, body, read, now_str(when)),
            )

        add_notification(john, "New Message", "New message from Sarah Jenkins",
                         "Got the Q4 budget file, thanks! I’ll review the totals and send notes back shortly.", 0, -40)
        add_notification(john, "New Message", "New message from Marcus Vance",
                         "Sent over the updated project slides—let me know if they opened.", 0, -120)
        add_notification(john, "File Transfer", "Transfer complete: Q4_Budget_Summary.xlsx",
                         "Received from Sarah Jenkins and saved to Downloads.", 1, -10)
        add_notification(john, "Bluetooth Connection", "Connected to OFFICE-SARAH-PC",
                         "Trusted Bluetooth link established.", 1, -60)
        add_notification(john, "File Transfer", "Transfer failed: Training_Video_Intro.mp4",
                         "Priya Nair's workstation went out of Bluetooth range.", 1, -60 * 30)
        add_notification(1, "Administrator Approval", "3 approval requests awaiting action",
                         "New user registrations and device admission requests need primary administrator review.", 0, -30)
        add_notification(1, "Security Alert", "Quarantined file requires deletion",
                         "Invoice_Macro_2026.xlsm was blocked by Microsoft Defender.", 0, -60 * 24)

        from . import approval_service

        def add_approval(rtype, requester, requester_uid, target, details, status, created,
                         initiator=None, first=None, first_at="", payload=None, resolved="",
                         second=None, second_at=""):
            approval_service.seed_approval(
                self, request_type=rtype, requester=requester, requester_uid=requester_uid,
                target=target, details=details, status=status, created_minutes=created,
                initiator_admin_id=initiator, first_admin_id=first,
                first_approved_minutes=first_at, payload=payload or {},
                resolved_minutes=resolved, second_admin_id=second,
                second_approved_minutes=second_at,
            )

        add_approval("New User Registration", "Elena Rostova", elena, "USR-1007",
                     "Elena Rostova (elena.rostova@fileshare.local) requested account access from GUEST-ELENA-LT.",
                     "Pending First Approval", -120, payload={"user_id": elena})
        add_approval("New User Registration", "David Chen", david, "USR-1008",
                     "David Chen (david.chen@fileshare.local) requested account access from DESK-DAVID-PC.",
                     "Pending First Approval", -60, payload={"user_id": david})
        add_approval("New Device Admission", "Sarah Jenkins", sarah, "GUEST-ELENA-LT",
                     "Admit GUEST-ELENA-LT (D2:61:8E:03:F1:49) as an authorized network device for Elena Rostova.",
                     "Pending First Approval", -30, payload={"device_id": dev_elena})
        add_approval("Device Revocation", "Alex Rivera", 1, "WS-CONTRACTOR-09",
                     "Revoke trust and network authorization for WS-CONTRACTOR-09 (Device ID: 8B:41:09:CC:72:1A) following project offboarding.",
                     "Pending First Approval", -120, initiator=1, first=1, first_at=-120,
                     payload={"device_id": dev_contractor})
        add_approval("Security Policy Change", "Alex Rivera", 1, "SHA-256 integrity policy",
                     "Require SHA-256 verification for every received file before Defender inspection.",
                     "Pending First Approval", -180, initiator=1, first=1, first_at=-180,
                     payload={"policy": "sha256_required"})
        add_approval("Safe Mode Deactivation", "Alex Rivera", 1, "Network Safe Mode",
                     "Return the network to strict approved-devices-only admission.",
                     "Approved", -60 * 24, initiator=1, first=1, first_at=-60 * 24,
                     second=1, second_at=-60 * 24 + 5, resolved=-60 * 24 + 6,
                     payload={"safe_mode": "0"})
        add_approval("Security Policy Change", "Alex Rivera", 1, "Automatic transfer acceptance",
                     "Allow auto-acceptance for all nearby devices.",
                     "Rejected", -60 * 24 * 3, initiator=1, first=1, first_at=-60 * 24 * 3,
                     second=1, second_at=-60 * 24 * 3 + 20, resolved=-60 * 24 * 3 + 20,
                     payload={"policy": "auto_accept_all"})

        from . import audit_service

        def add_audit(actor, category, action, detail, severity, when):
            audit_service.record(self, actor, action, detail, category, severity,
                                 created_at=now_str(when))

        add_audit("Defender Engine", "Security Actions", "Threat Detected — Blocked and Quarantined",
                  "Invoice_Macro_2026.xlsm from WS-FINANCE-03 — TrojanDownloader:O97M/Donoff", "Critical", -60 * 24)
        add_audit("Alex Rivera", "Governance", "Safe Mode Deactivated",
                  "Network returned to strict admission policy after primary administrator approval.", "Success", -60 * 24 + 6)
        add_audit("Alex Rivera", "Device Admissions", "New Device Admitted",
                  "DESIGN-WS-04 admitted to the authorized network.", "Success", -60 * 48)
        add_audit("Alex Rivera", "Governance", "Admission Endorsed",
                  "Elena Rostova registration awaiting Primary Administrator review.", "Info", -180)
        add_audit("Defender Engine", "Security Actions", "Inspection Incomplete",
                  "Archive_PasswordProtected.7z could not be unpacked by Defender.", "Warning", -180)
        add_audit("Alex Rivera", "Device Admissions", "Device Trust Revoked",
                  "WS-CONTRACTOR-09 access revoked after offboarding.", "Warning", -60 * 30)
        add_audit("Alex Rivera", "Governance", "User Account Suspended",
                  "Account suspended after repeated policy violations.", "Critical", -60 * 72)
        add_audit("Transfer Service", "Security Actions", "Integrity & Scan Passed",
                  "Contract_Amendment_Signed.pdf integrity verified and Defender inspection returned clean.", "Success", -120)

    # ------------------------------------------------------------- settings
    def get_app_setting(self, key: str, default: str = "") -> str:
        row = self.one("SELECT value FROM app_settings WHERE key=?", (key,))
        return row["value"] if row else default

    def set_app_setting(self, key: str, value) -> None:
        self.execute(
            "INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    def get_user_setting(self, user_id: int, key: str, default: str = "") -> str:
        row = self.one("SELECT value FROM user_settings WHERE user_id=? AND key=?", (user_id, key))
        return row["value"] if row else default

    def set_user_setting(self, user_id: int, key: str, value) -> None:
        self.execute(
            "INSERT INTO user_settings(user_id,key,value) VALUES(?,?,?) "
            "ON CONFLICT(user_id,key) DO UPDATE SET value=excluded.value",
            (user_id, key, str(value)),
        )


_db: DB | None = None


def get_db() -> DB:
    global _db
    if _db is None:
        _db = DB()
    return _db


def set_db(db: DB) -> None:
    """Used by tests to point the application at an isolated database."""
    global _db
    _db = db
