"""Core logic and loopback-transport tests for Bluetooth Desktop FileShare.

Run from the project root:

    .venv\\Scripts\\python.exe -m unittest discover -s tests -v

All tests use isolated temporary SQLite databases and the loopback TCP test
transport (FILESHARE_TEST_TRANSPORT=tcp); they never touch the real database
or bind the Bluetooth RFCOMM adapter.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_BOOTSTRAP_DIR = Path(tempfile.mkdtemp(prefix="fileshare_test_boot_"))
os.environ["FILESHARE_DB_PATH"] = str(_BOOTSTRAP_DIR / "bootstrap.db")
os.environ["FILESHARE_TEST_TRANSPORT"] = "tcp"
os.environ["FILESHARE_TCP_PORT"] = "47615"

from PySide6.QtCore import QCoreApplication  # noqa: E402

from fileshare import bluetooth, security, services, session_manager  # noqa: E402
from fileshare.db import DB, get_db, now_str, set_db  # noqa: E402

app = QCoreApplication.instance() or QCoreApplication([])


def wait_until(predicate, timeout: float = 10.0, interval: float = 0.05) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        app.processEvents()
        if predicate():
            return True
        time.sleep(interval)
    app.processEvents()
    return bool(predicate())


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class IsolatedDBTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fileshare_case_"))
        self.db = DB(self.tmp / "test.db")
        set_db(self.db)
        self.db.init(seed=True)
        self.alex = services.find_user("admin@fileshare.local")
        self.maya = services.find_user("maya.lin@fileshare.local")
        self.john = services.find_user("john.doe@fileshare.local")
        self.sarah = services.find_user("sarah.jenkins@fileshare.local")
        self.admin_session = session_manager.create_session(self.alex["id"], elevated=True, db=self.db)
        self.john_session = session_manager.create_session(self.john["id"], db=self.db)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class AuthAndAccountTests(IsolatedDBTest):
    def test_seed_accounts_and_authenticate(self):
        self.assertEqual(self.alex["role"], "Administrator")
        self.assertEqual(self.alex["admin_title"], "Primary Administrator")
        self.assertIsNone(self.maya)
        self.assertEqual(self.db.scalar("SELECT COUNT(*) FROM users WHERE role='Administrator' AND status='Active'"), 1)
        self.assertEqual(self.john["role"], "Regular User")

        user, err = services.authenticate("john.doe@fileshare.local", "User1234!")
        self.assertIsNotNone(user)
        self.assertEqual(err, "")
        user, err = services.authenticate("john.doe", "User1234!")  # username login
        self.assertEqual(user["id"], self.john["id"])

        user, err = services.authenticate("john.doe@fileshare.local", "WrongPass1!")
        self.assertIsNone(user)
        self.assertIn("invalid username or password", err.lower())
        user, err = services.authenticate("", "x")
        self.assertIsNone(user)
        user, err = services.authenticate("nobody@example.com", "Whatever1!")
        self.assertIsNone(user)
        self.assertIn("invalid username or password", err.lower())

    def test_pending_registration_blocks_login_until_single_primary_approval(self):
        ok, msg, uid = services.register_user(
            "Nina Patel", "nina.patel", "nina.patel@example.com", "Quartz!River82", "NINA-LAPTOP")
        self.assertTrue(ok, msg)
        self.assertIsInstance(uid, int)

        user, err = services.authenticate("nina.patel@example.com", "Quartz!River82")
        self.assertIsNone(user)
        self.assertIn("pending primary administrator approval", err.lower())

        appr = self.db.one("SELECT * FROM approvals WHERE request_type='New User Registration' AND requester='Nina Patel'")
        self.assertIsNotNone(appr)
        self.assertEqual(appr["status"], "Pending First Approval")

        ok, msg = services.approve_request(appr["id"], self.alex, session_token=self.admin_session)
        self.assertTrue(ok, msg)
        row = self.db.one("SELECT * FROM approvals WHERE id=?", (appr["id"],))
        self.assertEqual(row["status"], "Approved")
        self.assertEqual(row["first_admin_id"], self.alex["id"])
        self.assertEqual(self.db.one("SELECT status FROM users WHERE id=?", (uid,))["status"], "Active")

        # The single decision resolves the request; a second decision is rejected.
        ok, msg = services.approve_request(appr["id"], self.alex, session_token=self.admin_session)
        self.assertFalse(ok)
        self.assertIn("already been resolved", msg)
        self.assertTrue(row["resolved_at"])
        self.assertEqual(self.db.one("SELECT status FROM users WHERE id=?", (uid,))["status"], "Active")
        dev = self.db.one("SELECT * FROM devices WHERE user_id=?", (uid,))
        self.assertEqual(dev["authorized"], 1)
        self.assertEqual(dev["trusted"], 1)

        user, err = services.authenticate("nina.patel@example.com", "Quartz!River82")
        self.assertIsNotNone(user, err)
        self.assertEqual(user["role"], "Regular User")

        notif = self.db.one("SELECT * FROM notifications WHERE user_id=? AND title LIKE '%approved%'", (uid,))
        self.assertIsNotNone(notif)
        audit = self.db.one("SELECT * FROM audit_logs WHERE action LIKE '%approved' ORDER BY id DESC")
        self.assertIsNotNone(audit)

        ok, msg = services.approve_request(appr["id"], self.alex, session_token=self.admin_session)
        self.assertFalse(ok)
        self.assertIn("already been resolved", msg)

    def test_registration_validation_duplicates(self):
        ok, msg, uid = services.register_user("", "u", "bad", "123", "")
        self.assertFalse(ok)
        self.assertIsNone(uid)
        ok, msg, _ = services.register_user("X Y", "ab", "xy@example.com", "Maple!Orbit82", "PC")
        self.assertFalse(ok)
        ok, msg, _ = services.register_user("X Y", "validname", "not-an-email", "Maple!Orbit82", "PC")
        self.assertFalse(ok)
        ok, msg, _ = services.register_user("X Y", "validname", "xy@example.com", "short", "PC")
        self.assertFalse(ok)
        ok, msg, _ = services.register_user("X Y", "validname", "xy@example.com", "Maple!Orbit82", "")
        self.assertFalse(ok)
        ok, msg, _ = services.register_user(
            "John Again", "john.doe", "other@example.com", "Maple!Orbit82", "PC")
        self.assertFalse(ok)
        self.assertIn("username", msg.lower())
        ok, msg, _ = services.register_user(
            "John Again", "john.other", "john.doe@fileshare.local", "Maple!Orbit82", "PC")
        self.assertFalse(ok)
        self.assertIn("email", msg.lower())

    def test_rejected_and_suspended_accounts_cannot_login(self):
        ok, _, uid = services.register_user("Ravi Rao", "ravi.rao", "ravi@example.com", "Saffron!Trail83", "RAVI-PC")
        self.assertTrue(ok)
        appr = self.db.one(
            "SELECT * FROM approvals WHERE request_type='New User Registration' AND requester='Ravi Rao'")
        ok, msg = services.reject_request(appr["id"], self.alex, "Not a recognized employee.",
                                          session_token=self.admin_session)
        self.assertTrue(ok, msg)
        row = self.db.one("SELECT * FROM approvals WHERE id=?", (appr["id"],))
        self.assertEqual(row["status"], "Rejected")
        self.assertEqual(row["first_admin_id"], self.alex["id"])
        self.assertEqual(self.db.one("SELECT status FROM users WHERE id=?", (uid,))["status"], "Rejected")
        user, err = services.authenticate("ravi@example.com", "Saffron!Trail83")
        self.assertIsNone(user)
        self.assertIn("registration was rejected", err.lower())

        self.db.execute("UPDATE users SET status='Suspended' WHERE id=?", (uid,))
        user, err = services.authenticate("ravi@example.com", "Saffron!Trail83")
        self.assertIsNone(user)
        self.assertIn("suspended", err.lower())

    def test_only_active_administrators_can_approve_or_reject(self):
        ok, _, uid = services.register_user("Nina Patel", "nina.patel", "nina@example.com", "Quartz!River82", "NINA-PC")
        self.assertTrue(ok)
        appr = self.db.one("SELECT * FROM approvals WHERE requester='Nina Patel'")
        ok, msg = services.approve_request(appr["id"], self.john, session_token=self.john_session)
        self.assertFalse(ok)
        self.assertIn("administrator", msg.lower())
        ok, msg = services.reject_request(appr["id"], self.john, session_token=self.john_session)
        self.assertFalse(ok)
        self.assertIn("administrator", msg.lower())
        self.assertEqual(self.db.one("SELECT status FROM approvals WHERE id=?", (appr["id"],))["status"],
                         "Pending First Approval")

    def test_primary_initiator_can_approve_own_request_once(self):
        sid = self.sarah["id"]
        aid = services.create_approval(
            "User Suspension", requester=self.alex["name"], requester_uid=self.alex["id"],
            target="USR-1004", details="Suspend Sarah Jenkins pending review.",
            payload={"user_id": sid}, initiator_admin=self.alex, session_token=self.admin_session)
        appr = self.db.one("SELECT * FROM approvals WHERE id=?", (aid,))
        self.assertEqual(appr["status"], "Pending First Approval")
        self.assertEqual(appr["initiator_admin_id"], self.alex["id"])
        self.assertEqual(appr["first_admin_id"], self.alex["id"])

        ok, msg = services.approve_request(aid, self.alex, session_token=self.admin_session)
        self.assertTrue(ok, msg)
        self.assertEqual(self.db.one("SELECT status FROM users WHERE id=?", (sid,))["status"], "Suspended")
        user, err = services.authenticate("sarah.jenkins@fileshare.local", "User1234!")
        self.assertIsNone(user)
        self.assertIn("suspended", err.lower())

    def test_safe_mode_uses_one_primary_admin_approval_and_default_is_off(self):
        self.assertFalse(services.safe_mode_active())
        aid = services.create_approval(
            "Safe Mode Activation", requester=self.alex["name"], requester_uid=self.alex["id"],
            target="Network Safe Mode", details="Activate Safe Mode for onboarding.",
            payload={"safe_mode": "1"}, initiator_admin=self.alex, session_token=self.admin_session)
        self.assertTrue(services.approve_request(aid, self.alex, session_token=self.admin_session)[0])
        self.assertTrue(services.safe_mode_active())
        self.assertEqual(self.db.one("SELECT status FROM approvals WHERE id=?", (aid,))["status"], "Approved")

    def test_password_change_and_settings(self):
        ok, msg = services.change_password(self.john["id"], "WrongPass1!", "Maple!Orbit82", session_token=self.john_session)
        self.assertFalse(ok)
        ok, msg = services.change_password(self.john["id"], "User1234!", "short", session_token=self.john_session)
        self.assertFalse(ok)
        ok, msg = services.change_password(self.john["id"], "User1234!", "Maple!Orbit82", session_token=self.john_session)
        self.assertTrue(ok, msg)
        self.assertIsNone(services.authenticate("john.doe@fileshare.local", "User1234!")[0])
        self.assertIsNotNone(services.authenticate("john.doe@fileshare.local", "Maple!Orbit82")[0])

        self.assertEqual(services.user_setting(self.john["id"], "inactivity_lock"), "15")
        services.set_user_setting(self.john["id"], "inactivity_lock", "30")
        self.assertEqual(services.user_setting(self.john["id"], "inactivity_lock"), "30")
        self.assertEqual(services.user_setting(self.john["id"], "confirm_incoming"), "1")
        self.assertEqual(services.unread_messages(self.john["id"]), 2)
        self.assertGreater(services.unread_notifications(self.alex["id"]), 0)


class SecurityTests(IsolatedDBTest):
    def test_password_hashing_and_file_helpers(self):
        salt, digest = security.hash_password("Secret123!")
        self.assertEqual(salt, "")
        self.assertTrue(digest.startswith("$argon2id$"))
        self.assertTrue(security.verify_password("Secret123!", salt, digest))
        self.assertFalse(security.verify_password("secret123!", salt, digest))
        salt2, digest2 = security.hash_password("Secret123!")
        self.assertEqual(salt, salt2)
        self.assertNotEqual(digest, digest2)

        path = self.tmp / "sample.bin"
        data = os.urandom(150_000)
        path.write_bytes(data)
        self.assertEqual(security.sha256_file(path), hashlib.sha256(data).hexdigest())

        self.assertEqual(bluetooth.safe_filename("../../evil.txt"), "evil.txt")
        self.assertEqual(bluetooth.safe_filename("C:\\Temp\\report.pdf"), "report.pdf")
        self.assertEqual(bluetooth.safe_filename(".."), "received_file")
        self.assertEqual(bluetooth.safe_filename('bad<>:"|?*name'), "badname")

        folder = self.tmp / "dest"
        folder.mkdir()
        (folder / "a.txt").write_text("one")
        self.assertEqual(bluetooth.unique_path(folder, "a.txt").name, "a (1).txt")
        (folder / "a (1).txt").write_text("two")
        self.assertEqual(bluetooth.unique_path(folder, "a.txt").name, "a (2).txt")

    def test_frame_protocol_roundtrip_and_bad_frames(self):
        a, b = socket.socketpair()
        try:
            bluetooth.send_frame(a, {"type": "hello", "name": "Ünicode", "n": 3})
            frame = bluetooth.recv_frame(b)
            self.assertEqual(frame, {"type": "hello", "name": "Ünicode", "n": 3})

            b.sendall(struct.pack(">I", 0))
            with self.assertRaises(ValueError):
                bluetooth.recv_frame(a)
        finally:
            a.close()
            b.close()

        a, b = socket.socketpair()
        try:
            b.sendall(struct.pack(">I", bluetooth.MAX_FRAME + 1))
            with self.assertRaises(ValueError):
                bluetooth.recv_frame(a)
        finally:
            a.close()
            b.close()

    def test_scan_file_missing_and_real_defender_result(self):
        res = security.scan_file(self.tmp / "does-not-exist.bin")
        self.assertEqual(res["result"], "incomplete")
        self.assertIn("not found", res["detail"].lower())

        sample = self.tmp / "harmless.txt"
        sample.write_text("hello from the FileShare test suite\n", encoding="utf-8")
        res = security.scan_file(sample)
        self.assertIn(res["result"], ("clean", "incomplete"))
        self.assertTrue(res["detail"])
        if res["result"] == "clean":
            self.assertIn("no threats", res["detail"].lower())

        status = security.defender_status(force=True)
        for key in ("available", "realtime", "service_enabled", "reason"):
            self.assertIn(key, status)
        self.assertIsInstance(status["available"], bool)


class LoopbackTransportTests(IsolatedDBTest):
    def setUp(self):
        super().setUp()
        self._orig_staging = bluetooth.STAGING_DIR
        self._orig_quarantine = bluetooth.QUARANTINE_DIR
        self._orig_scan = security.scan_file
        self.staging = self.tmp / "staging"
        self.quarantine = self.tmp / "quarantine"
        self.downloads = self.tmp / "downloads"
        self.staging.mkdir()
        self.quarantine.mkdir()
        bluetooth.STAGING_DIR = self.staging
        bluetooth.QUARANTINE_DIR = self.quarantine

        services.set_user_setting(self.sarah["id"], "download_folder", str(self.downloads))
        services.set_user_setting(self.sarah["id"], "notify_new_messages", "1")

        self.svc_a = bluetooth.BTService()
        self.svc_b = bluetooth.BTService()
        self.svc_a.mode = "tcp"
        self.svc_b.mode = "tcp"
        self.port_a = free_port()
        self.port_b = free_port()
        while self.port_b == self.port_a:
            self.port_b = free_port()
        self.svc_a.listen_port = self.port_a
        self.svc_b.listen_port = self.port_b
        self.addr_b = f"127.0.0.1:{self.port_b}"
        self.svc_a.start(self.john)
        self.svc_b.start(self.sarah)
        self.assertTrue(wait_until(lambda: self.svc_a.available and self.svc_b.available, 8),
                        "loopback test transports did not start")
        self.assertEqual(self.svc_b.local_port, self.port_b)

    def tearDown(self):
        self.svc_a.stop()
        self.svc_b.stop()
        for svc in (self.svc_a, self.svc_b):
            t = getattr(svc, "_server_thread", None)
            if t is not None:
                t.join(timeout=2.0)
        security.scan_file = self._orig_scan
        bluetooth.STAGING_DIR = self._orig_staging
        bluetooth.QUARANTINE_DIR = self._orig_quarantine
        super().tearDown()

    # -------------------------------------------------------------- helpers
    def _file_transfer(self, data: bytes, name: str = "report.bin", scan=None):
        path = self.tmp / name
        path.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        now = now_str()
        tid = self.db.execute(
            "INSERT INTO transfers(user_id,filename,direction,peer_device_id,peer_name,peer_device,peer_address,"
            "size_bytes,sha256,status,progress,note,source_path,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.john["id"], name, "Outgoing", None, "Sarah Jenkins", "OFFICE-SARAH-PC",
             self.addr_b, len(data), sha, "Queued", 0, "Test transfer", str(path), now, now),
        )
        if scan is not None:
            security.scan_file = lambda _p: dict(scan)
        offers = []
        self.svc_b.incoming_offer.connect(lambda offer: offers.append(dict(offer)))
        return tid, offers

    def _authorize_offer(self, offers, accept: bool = True):
        deadline = time.time() + 15
        while time.time() < deadline:
            app.processEvents()
            if offers:
                offer = offers[-1]
                self.svc_b.respond_offer(offer["offer_key"], accept)
                return offer
            time.sleep(0.03)
        self.fail("incoming offer was not received")

    def _sender_transfer(self, tid):
        return self.db.one("SELECT * FROM transfers WHERE id=?", (tid,))

    def _receiver_transfer(self, name):
        return self.db.one(
            "SELECT * FROM transfers WHERE user_id=? AND direction='Incoming' AND filename=? ORDER BY id DESC",
            (self.sarah["id"], name))

    # ---------------------------------------------------------------- tests
    def test_private_message_delivery_over_loopback_transport(self):
        body = "Hello Sarah — this message travelled over the test transport."
        mid = self.db.execute(
            "INSERT INTO messages(user_id,peer_device_id,peer_name,peer_address,direction,body,status,read,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (self.john["id"], None, "Sarah Jenkins", self.addr_b, "out", body, "Queued", 1, now_str()),
        )
        self.svc_a.send_message(mid, self.addr_b)
        self.assertTrue(wait_until(
            lambda: self.db.one("SELECT status FROM messages WHERE id=?", (mid,))["status"] == "Delivered", 12),
            "outgoing message was not marked Delivered")

        received = self.db.one(
            "SELECT * FROM messages WHERE user_id=? AND direction='in' ORDER BY id DESC", (self.sarah["id"],))
        self.assertIsNotNone(received)
        self.assertEqual(received["body"], body)
        self.assertEqual(received["peer_name"], "John Doe")
        self.assertEqual(received["status"], "Received")
        self.assertEqual(received["read"], 0)
        self.assertTrue(services.user_setting(self.sarah["id"], "hide_message_previews") in ("0", "1"))
        notif = self.db.one(
            "SELECT * FROM notifications WHERE user_id=? AND title LIKE 'New message from%' ORDER BY id DESC",
            (self.sarah["id"],))
        self.assertIsNotNone(notif)
        # Private message body is never written to audit logs.
        leaked = self.db.query("SELECT * FROM audit_logs WHERE detail LIKE ?", (f"%{body[:20]}%",))
        self.assertEqual(leaked, [])

    def test_file_transfer_accepted_clean_scan(self):
        data = os.urandom(220_000)
        scan = {"result": "clean", "threat_name": "",
                "detail": "Defender inspection finished: No Threats Detected."}
        tid, offers = self._file_transfer(data, "quarterly_plan.bin", scan=scan)
        self.svc_a.send_file(tid, self.addr_b)

        offer = self._authorize_offer(offers, accept=True)
        self.assertEqual(offer["filename"], "quarterly_plan.bin")
        self.assertEqual(offer["size"], len(data))
        self.assertEqual(offer["sender_name"], "John Doe")

        self.assertTrue(wait_until(
            lambda: self._sender_transfer(tid)["status"] == "Completed"
            and (self._receiver_transfer("quarterly_plan.bin") or {}).get("status") == "Completed", 25),
            "file transfer did not complete on both sides")

        sender = self._sender_transfer(tid)
        receiver = self._receiver_transfer("quarterly_plan.bin")
        self.assertEqual(sender["error"], "")
        self.assertEqual(sender["progress"], 100)
        saved = Path(receiver["saved_path"])
        self.assertTrue(saved.is_file())
        self.assertEqual(saved.parent, self.downloads)
        self.assertEqual(saved.read_bytes(), data)

        insp = self.db.one(
            "SELECT * FROM inspections WHERE user_id=? AND filename=? ORDER BY id DESC",
            (self.sarah["id"], "quarterly_plan.bin"))
        self.assertIsNotNone(insp)
        self.assertEqual(insp["result"], "No Threats Detected")
        self.assertEqual(insp["integrity"], "Checksum Matched")
        self.assertEqual(insp["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(self.db.query(
            "SELECT * FROM quarantine WHERE filename=?", ("quarterly_plan.bin",)), [])

        audit = self.db.one("SELECT * FROM audit_logs WHERE action='File delivered over Bluetooth' ORDER BY id DESC")
        self.assertIsNotNone(audit)
        notif = self.db.one(
            "SELECT * FROM notifications WHERE user_id=? AND title LIKE 'Transfer complete%' ORDER BY id DESC",
            (self.sarah["id"],))
        self.assertIsNotNone(notif)

    def test_file_transfer_declined_by_recipient(self):
        data = b"small file the recipient will reject" * 10
        tid, offers = self._file_transfer(data, "declined.txt")
        self.svc_a.send_file(tid, self.addr_b)
        self._authorize_offer(offers, accept=False)

        self.assertTrue(wait_until(
            lambda: self._sender_transfer(tid)["status"] == "Failed"
            and (self._receiver_transfer("declined.txt") or {}).get("status") == "Cancelled", 15))
        sender = self._sender_transfer(tid)
        receiver = self._receiver_transfer("declined.txt")
        self.assertIn("declined", sender["error"].lower())
        self.assertEqual(receiver["error"], "Rejected by recipient")
        self.assertFalse((self.downloads / "declined.txt").exists())

    def test_threat_is_quarantined_and_blocked(self):
        scan = {"result": "threat", "threat_name": "EICAR-Test-Threat",
                "detail": "Microsoft Defender flagged EICAR-Test-Threat. The file was blocked and moved to quarantine."}
        data = b"pretend malicious payload" * 100
        tid, offers = self._file_transfer(data, "invoice_macro.bin", scan=scan)
        self.svc_a.send_file(tid, self.addr_b)
        self._authorize_offer(offers, accept=True)

        self.assertTrue(wait_until(
            lambda: self._sender_transfer(tid)["status"] == "Failed"
            and (self._receiver_transfer("invoice_macro.bin") or {}).get("status") == "Failed", 20),
            "threat transfer did not resolve on both sides")
        sender = self._sender_transfer(tid)
        receiver = self._receiver_transfer("invoice_macro.bin")
        self.assertIn("Defender", sender["error"])
        self.assertIn("Defender", receiver["error"])
        self.assertIn("EICAR-Test-Threat", receiver["error"])
        self.assertFalse((self.downloads / "invoice_macro.bin").exists())

        q = self.db.one("SELECT * FROM quarantine ORDER BY id DESC")
        self.assertIsNotNone(q)
        self.assertEqual(q["filename"], "invoice_macro.bin")
        self.assertEqual(q["threat_name"], "EICAR-Test-Threat")
        qpath = Path(q["path"])
        self.assertTrue(qpath.is_file())
        self.assertEqual(qpath.parent, self.quarantine)

        insp = self.db.one(
            "SELECT * FROM inspections WHERE user_id=? AND filename=? ORDER BY id DESC",
            (self.sarah["id"], "invoice_macro.bin"))
        self.assertEqual(insp["result"], "Threat Detected — Blocked and Quarantined")
        self.assertEqual(insp["file_path"], str(qpath))
        self.assertIsNotNone(self.db.one(
            "SELECT * FROM audit_logs WHERE action='Threat Detected — Blocked and Quarantined' ORDER BY id DESC"))
        self.assertIsNotNone(self.db.one(
            "SELECT * FROM notifications WHERE user_id=? AND title LIKE 'Threat blocked%'", (self.sarah["id"],)))

    def test_incomplete_inspection_is_delivered_but_marked_unverified(self):
        scan = {"result": "incomplete", "threat_name": "",
                "detail": "Defender inspection did not complete (exit code 5). File remains unverified."}
        data = b"archive bytes" * 300
        tid, offers = self._file_transfer(data, "archive.7z", scan=scan)
        self.svc_a.send_file(tid, self.addr_b)
        self._authorize_offer(offers, accept=True)

        self.assertTrue(wait_until(
            lambda: self._sender_transfer(tid)["status"] == "Completed"
            and (self._receiver_transfer("archive.7z") or {}).get("status") == "Completed", 20))
        receiver = self._receiver_transfer("archive.7z")
        saved = Path(receiver["saved_path"])
        self.assertTrue(saved.is_file())
        self.assertEqual(saved.read_bytes(), data)
        insp = self.db.one(
            "SELECT * FROM inspections WHERE user_id=? AND filename=? ORDER BY id DESC",
            (self.sarah["id"], "archive.7z"))
        self.assertIn("Unverified", insp["result"])
        self.assertIn("Incomplete", insp["result"])
        audit = self.db.one("SELECT * FROM audit_logs WHERE action='Inspection Incomplete' ORDER BY id DESC")
        self.assertIsNotNone(audit)
        self.assertEqual(audit["severity"], "Warning")
        notif = self.db.one(
            "SELECT * FROM notifications WHERE user_id=? AND title LIKE '%remains unverified%' ORDER BY id DESC",
            (self.sarah["id"],))
        self.assertIsNotNone(notif)

    def test_queued_message_retries_only_for_online_contacts(self):
        online_id = self.db.execute(
            "INSERT INTO devices(user_id,name,owner_name,role,address,device_id,trusted,authorized,online,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (self.john["id"], "SARAH-LOOPBACK", "Sarah Jenkins", "Regular User", self.addr_b, "",
             1, 1, 1, now_str()),
        )
        offline_id = self.db.execute(
            "INSERT INTO devices(user_id,name,owner_name,role,address,device_id,trusted,authorized,online,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (self.john["id"], "OFFLINE-PEER", "Offline Peer", "Regular User",
             f"127.0.0.1:{free_port()}", "", 1, 1, 0, now_str()),
        )
        m_online = self.db.execute(
            "INSERT INTO messages(user_id,peer_device_id,peer_name,peer_address,direction,body,status,read,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (self.john["id"], online_id, "Sarah Jenkins", self.addr_b, "out", "Queued hello", "Queued", 1, now_str()),
        )
        m_offline = self.db.execute(
            "INSERT INTO messages(user_id,peer_device_id,peer_name,peer_address,direction,body,status,read,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (self.john["id"], offline_id, "Offline Peer", "127.0.0.1:9", "out", "Do not send yet",
             "Queued", 1, now_str()),
        )
        self.svc_a.retry_queued_messages(self.john["id"])
        self.assertTrue(wait_until(
            lambda: self.db.one("SELECT status FROM messages WHERE id=?", (m_online,))["status"] == "Delivered", 12))
        time.sleep(0.2)
        self.assertEqual(
            self.db.one("SELECT status FROM messages WHERE id=?", (m_offline,))["status"], "Queued")
        received = self.db.one(
            "SELECT * FROM messages WHERE user_id=? AND direction='in' ORDER BY id DESC", (self.sarah["id"],))
        self.assertIsNotNone(received)
        self.assertEqual(received["body"], "Queued hello")

    def test_ping_reports_reachable_and_unreachable(self):
        results = []
        self.svc_a.ping_result.connect(lambda did, ok, msg: results.append((did, ok, msg)))
        reachable = self.db.execute(
            "INSERT INTO devices(user_id,name,owner_name,role,address,device_id,trusted,authorized,online,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (self.sarah["id"], "TEST-PEER", "Sarah Jenkins", "Regular User", self.addr_b, "", 1, 1, 0, now_str()),
        )
        self.svc_a.ping_device(reachable)
        self.assertTrue(wait_until(lambda: any(r[0] == reachable for r in results), 10))
        ok = [r for r in results if r[0] == reachable][0]
        self.assertTrue(ok[1], ok[2])
        self.assertEqual(self.db.one("SELECT online FROM devices WHERE id=?", (reachable,))["online"], 1)

        dead = self.db.execute(
            "INSERT INTO devices(user_id,name,owner_name,role,address,device_id,trusted,authorized,online,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (self.sarah["id"], "DEAD-PEER", "Sarah Jenkins", "Regular User",
             f"127.0.0.1:{free_port()}", "", 1, 1, 1, now_str()),
        )
        self.svc_a.ping_device(dead)
        self.assertTrue(wait_until(lambda: any(r[0] == dead for r in results), 12))
        bad = [r for r in results if r[0] == dead][0]
        self.assertFalse(bad[1])
        self.assertTrue(bad[2])
        self.assertEqual(self.db.one("SELECT online FROM devices WHERE id=?", (dead,))["online"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
