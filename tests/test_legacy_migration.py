"""Regression coverage for upgrading the first compact SQLite database."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from fileshare.database.connection import database_integrity, run_migrations


class LegacyMigrationTests(unittest.TestCase):
    def test_compact_legacy_schema_is_upgraded_without_losing_users(self):
        with tempfile.TemporaryDirectory(prefix="fileshare_legacy_migration_") as folder:
            path = Path(folder) / "legacy.db"
            conn = sqlite3.connect(path)
            conn.executescript(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL, email TEXT NOT NULL, username TEXT NOT NULL,
                    password_hash TEXT NOT NULL, salt TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'Regular User',
                    status TEXT NOT NULL DEFAULT 'Active', created_at TEXT NOT NULL
                );
                CREATE TABLE devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
                    name TEXT NOT NULL, owner_name TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'Regular User', address TEXT NOT NULL DEFAULT '',
                    device_id TEXT NOT NULL DEFAULT '', trusted INTEGER NOT NULL DEFAULT 0,
                    authorized INTEGER NOT NULL DEFAULT 0, online INTEGER NOT NULL DEFAULT 0,
                    last_seen TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE transfers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL,
                    direction TEXT NOT NULL, peer TEXT NOT NULL DEFAULT '',
                    size INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'Queued',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, peer TEXT NOT NULL DEFAULT '',
                    body TEXT NOT NULL, direction TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE notifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
                    category TEXT NOT NULL DEFAULT 'System', title TEXT NOT NULL,
                    body TEXT NOT NULL DEFAULT '', read INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'System', action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'Info',
                    created_at TEXT NOT NULL
                );
                INSERT INTO users(name,email,username,password_hash,salt,role,status,created_at)
                VALUES('Legacy User','legacy@example.com','legacy','hash','salt','Regular User','Active','2026-12-23 00:00:00');
                """
            )
            conn.commit()
            conn.close()

            run_migrations(path)

            check = database_integrity(path)
            self.assertTrue(check["ok"], check)
            conn = sqlite3.connect(path)
            self.assertEqual(
                conn.execute("SELECT version_num FROM alembic_version").fetchone()[0],
                "0002_private_conversations",
            )
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)
            message_columns = {row[1] for row in conn.execute("PRAGMA table_info(messages)")}
            self.assertTrue({"user_id", "peer_device_id", "peer_name", "status"} <= message_columns)
            transfer_columns = {row[1] for row in conn.execute("PRAGMA table_info(transfers)")}
            self.assertTrue({"user_id", "peer_device_id", "size_bytes", "source_path", "transfer_token", "conversation_id"} <= transfer_columns)
            conversation_columns = {row[1] for row in conn.execute("PRAGMA table_info(conversations)")}
            self.assertTrue({"owner_user_id", "peer_user_id", "peer_device_id", "transfer_id", "transfer_token"} <= conversation_columns)
            conn.close()


if __name__ == "__main__":
    unittest.main()
