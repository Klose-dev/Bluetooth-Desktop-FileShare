"""Regression coverage for the single Primary Administrator governance model."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fileshare import approval_service, session_manager
from fileshare.db import DB


class PrimaryGovernanceTests(unittest.TestCase):
    def test_primary_admin_can_approve_own_request_in_one_step(self):
        with tempfile.TemporaryDirectory(prefix="fileshare_primary_governance_") as folder:
            db = DB(Path(folder) / "governance.db")
            db.init(seed=True)
            primary = db.one(
                "SELECT * FROM users WHERE role='Administrator' AND admin_title='Primary Administrator'"
            )
            self.assertIsNotNone(primary)
            self.assertIsNone(db.one("SELECT id FROM users WHERE admin_title='Secondary Administrator'"))
            token = session_manager.create_session(primary["id"], elevated=True, db=db)

            approval_id = approval_service.create_request(
                "Security Policy Change", primary["name"], primary["id"],
                "SHA-256 integrity policy", "Require SHA-256 verification.",
                payload={"policy": "sha256_required", "value": "1"}, db=db,
            )
            ok, message = approval_service.approve_request(
                approval_id, primary, session_token=token, db=db
            )
            self.assertTrue(ok, message)
            row = db.one("SELECT status FROM approvals WHERE id=?", (approval_id,))
            self.assertEqual(row["status"], "Approved")
            self.assertEqual(db.get_app_setting("policy_sha256_required"), "1")
            db.dispose()

    def test_non_primary_administrator_cannot_approve(self):
        with tempfile.TemporaryDirectory(prefix="fileshare_primary_governance_") as folder:
            db = DB(Path(folder) / "governance.db")
            db.init(seed=False)
            primary_id = db.execute(
                "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("Primary", "primary", "primary@example.com", "hash", "salt",
                 "Administrator", "Primary Administrator", "Active", "2026-12-23 00:00:00"),
            )
            secondary_id = db.execute(
                "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                ("Legacy", "legacy", "legacy@example.com", "hash", "salt",
                 "Administrator", "Secondary Administrator", "Active", "2026-12-23 00:00:00"),
            )
            primary = db.one("SELECT * FROM users WHERE id=?", (primary_id,))
            secondary = db.one("SELECT * FROM users WHERE id=?", (secondary_id,))
            token = session_manager.create_session(secondary_id, elevated=True, db=db)
            approval_id = approval_service.create_request(
                "Security Policy Change", primary["name"], primary["id"],
                "Policy", "Change policy.", payload={"policy": "test_policy", "value": "1"}, db=db,
            )
            ok, message = approval_service.approve_request(
                approval_id, secondary, session_token=token, db=db
            )
            self.assertFalse(ok)
            self.assertIn("Primary Administrator", message)
            db.dispose()


if __name__ == "__main__":
    unittest.main()
