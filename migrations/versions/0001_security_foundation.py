"""Security foundation: Argon2id, MFA, sessions, device identity, signed approvals,
tamper-evident audit chain, sync outbox/inbox and workload columns.

Revision ID: 0001_security_foundation
Revises:
Create Date: 2026-12-23

The migration is defensive: it can run on a brand-new database or on an
existing v2.x SQLite database. Existing tables are preserved; missing security
columns/tables are added and the existing audit rows are sealed into the
tamper-evident hash chain before append-only triggers are installed.
"""
from __future__ import annotations

import json
import uuid

import sqlalchemy as sa
from alembic import op

revision = "0001_security_foundation"
down_revision = None
branch_labels = None
depends_on = None


BASE_TABLES = [
    """CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL, salt TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'Regular User',
        admin_title TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Pending',
        computer_name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
        failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until TEXT NOT NULL DEFAULT '',
        lockout_count INTEGER NOT NULL DEFAULT 0, last_login_at TEXT NOT NULL DEFAULT '',
        credential_version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, name TEXT NOT NULL,
        owner_name TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'Regular User',
        address TEXT NOT NULL DEFAULT '', device_id TEXT NOT NULL DEFAULT '',
        trusted INTEGER NOT NULL DEFAULT 0, authorized INTEGER NOT NULL DEFAULT 0,
        online INTEGER NOT NULL DEFAULT 0, last_seen TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
        identity_id TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL DEFAULT '',
        revoked_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '',
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
    )""",
    """CREATE TABLE IF NOT EXISTS transfers (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, filename TEXT NOT NULL,
        direction TEXT NOT NULL, peer_device_id INTEGER, peer_name TEXT NOT NULL DEFAULT '',
        peer_device TEXT NOT NULL DEFAULT '', peer_address TEXT NOT NULL DEFAULT '',
        size_bytes INTEGER NOT NULL DEFAULT 0, sha256 TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'Queued', progress REAL NOT NULL DEFAULT 0,
        speed TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
        source_path TEXT NOT NULL DEFAULT '', saved_path TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT '', completed_at TEXT NOT NULL DEFAULT '',
        retry_count INTEGER NOT NULL DEFAULT 0, next_retry_at TEXT NOT NULL DEFAULT '',
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, peer_device_id INTEGER,
        peer_name TEXT NOT NULL, peer_address TEXT NOT NULL DEFAULT '', direction TEXT NOT NULL,
        body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Delivered', read INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL, delivered_at TEXT NOT NULL DEFAULT '',
        retry_count INTEGER NOT NULL DEFAULT 0, next_retry_at TEXT NOT NULL DEFAULT '',
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        category TEXT NOT NULL DEFAULT 'System', title TEXT NOT NULL, body TEXT NOT NULL DEFAULT '',
        read INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'System', action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT 'Info', created_at TEXT NOT NULL,
        event_id TEXT NOT NULL DEFAULT '', event_type TEXT NOT NULL DEFAULT '',
        actor_user_id INTEGER, actor_device_id TEXT NOT NULL DEFAULT '',
        outcome TEXT NOT NULL DEFAULT '', correlation_id TEXT NOT NULL DEFAULT '',
        prev_hash TEXT NOT NULL DEFAULT '', event_hash TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT, request_type TEXT NOT NULL, requester TEXT NOT NULL,
        requester_user_id INTEGER, target TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '',
        initiator_admin_id INTEGER, first_admin_id INTEGER, first_approved_at TEXT NOT NULL DEFAULT '',
        second_admin_id INTEGER, second_approved_at TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'Pending First Approval', payload TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL, resolved_at TEXT NOT NULL DEFAULT '',
        nonce TEXT NOT NULL DEFAULT '', request_hash TEXT NOT NULL DEFAULT '',
        expires_at TEXT NOT NULL DEFAULT '', initiator_sig TEXT NOT NULL DEFAULT '',
        first_sig TEXT NOT NULL DEFAULT '', second_sig TEXT NOT NULL DEFAULT '',
        first_signer_pub TEXT NOT NULL DEFAULT '', second_signer_pub TEXT NOT NULL DEFAULT '',
        first_signer_device TEXT NOT NULL DEFAULT '', second_signer_device TEXT NOT NULL DEFAULT '',
        initiator_signer_pub TEXT NOT NULL DEFAULT '', initiator_signer_device TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS inspections (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, filename TEXT NOT NULL,
        source_device TEXT NOT NULL DEFAULT '', sha256 TEXT NOT NULL DEFAULT '',
        integrity TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'Unverified — Inspection Incomplete',
        detail TEXT NOT NULL DEFAULT '', inspected_at TEXT NOT NULL, file_path TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS quarantine (
        id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL,
        threat_name TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS user_settings (
        user_id INTEGER NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (user_id, key),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    "CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
]

NEW_TABLES = [
    """CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, token_hash TEXT NOT NULL UNIQUE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL DEFAULT '',
        expires_at TEXT NOT NULL, idle_expires_at TEXT NOT NULL DEFAULT '',
        revoked_at TEXT NOT NULL DEFAULT '', elevated_until TEXT NOT NULL DEFAULT '',
        device_id TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS mfa_credentials (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        secret_enc BLOB, enabled INTEGER NOT NULL DEFAULT 0, enrolled_at TEXT NOT NULL DEFAULT '',
        last_used_step INTEGER NOT NULL DEFAULT 0, failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL, salt TEXT NOT NULL, used_at TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, identifier TEXT NOT NULL, user_id INTEGER,
        success INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '',
        event TEXT NOT NULL DEFAULT 'login', created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS device_identities (
        id INTEGER PRIMARY KEY AUTOINCREMENT, identity_id TEXT NOT NULL UNIQUE,
        device_id_display TEXT NOT NULL DEFAULT '', user_id INTEGER,
        computer_name TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL,
        private_key_ref TEXT NOT NULL, created_at TEXT NOT NULL,
        revoked_at TEXT NOT NULL DEFAULT '', last_seen_at TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS peer_identities (
        identity_id TEXT PRIMARY KEY, public_key TEXT NOT NULL, device_name TEXT NOT NULL DEFAULT '',
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_address TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS synchronization_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
        origin_device_id TEXT NOT NULL, event_type TEXT NOT NULL, aggregate_type TEXT NOT NULL,
        aggregate_id TEXT NOT NULL, version INTEGER NOT NULL, payload TEXT NOT NULL DEFAULT '{}',
        signature TEXT NOT NULL, signer_public_key TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'Recorded'
    )""",
    """CREATE TABLE IF NOT EXISTS sync_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL REFERENCES synchronization_events(event_id) ON DELETE CASCADE,
        target_device_id TEXT NOT NULL DEFAULT '*', state TEXT NOT NULL DEFAULT 'Pending',
        attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT '', acked_at TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS sync_inbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
        origin_device_id TEXT NOT NULL, payload_hash TEXT NOT NULL DEFAULT '',
        received_at TEXT NOT NULL, outcome TEXT NOT NULL DEFAULT 'Applied', detail TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS sync_state (
        aggregate_type TEXT NOT NULL, aggregate_id TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 0,
        last_event_id TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (aggregate_type, aggregate_id)
    )""",
]

# Columns added to pre-existing v2 tables when upgrading an existing database.
#
# The first shipped SQLite database predates the migration chain and has a few
# tables with the same names but substantially smaller shapes.  CREATE TABLE IF
# NOT EXISTS cannot repair those tables, so keep the compatibility additions
# explicit and additive.  Every added column has a safe default so existing
# rows remain readable and no user data is discarded.
LEGACY_COLUMNS = {
    "users": [
        ("admin_title", "TEXT NOT NULL DEFAULT ''"),
        ("computer_name", "TEXT NOT NULL DEFAULT ''"),
    ],
    "transfers": [
        ("user_id", "INTEGER"),
        ("peer_device_id", "INTEGER"),
        ("peer_name", "TEXT NOT NULL DEFAULT ''"),
        ("peer_device", "TEXT NOT NULL DEFAULT ''"),
        ("peer_address", "TEXT NOT NULL DEFAULT ''"),
        ("size_bytes", "INTEGER NOT NULL DEFAULT 0"),
        ("sha256", "TEXT NOT NULL DEFAULT ''"),
        ("progress", "REAL NOT NULL DEFAULT 0"),
        ("speed", "TEXT NOT NULL DEFAULT ''"),
        ("error", "TEXT NOT NULL DEFAULT ''"),
        ("note", "TEXT NOT NULL DEFAULT ''"),
        ("source_path", "TEXT NOT NULL DEFAULT ''"),
        ("saved_path", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ("completed_at", "TEXT NOT NULL DEFAULT ''"),
    ],
    "messages": [
        ("user_id", "INTEGER"),
        ("peer_device_id", "INTEGER"),
        ("peer_name", "TEXT NOT NULL DEFAULT ''"),
        ("peer_address", "TEXT NOT NULL DEFAULT ''"),
        ("status", "TEXT NOT NULL DEFAULT 'Delivered'"),
        ("read", "INTEGER NOT NULL DEFAULT 1"),
        ("delivered_at", "TEXT NOT NULL DEFAULT ''"),
    ],
}

ADDED_COLUMNS = {
    "users": [
        ("failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("locked_until", "TEXT NOT NULL DEFAULT ''"),
        ("lockout_count", "INTEGER NOT NULL DEFAULT 0"),
        ("last_login_at", "TEXT NOT NULL DEFAULT ''"),
        ("credential_version", "INTEGER NOT NULL DEFAULT 1"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ],
    "devices": [
        ("identity_id", "TEXT NOT NULL DEFAULT ''"),
        ("public_key", "TEXT NOT NULL DEFAULT ''"),
        ("revoked_at", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ],
    "transfers": [
        ("retry_count", "INTEGER NOT NULL DEFAULT 0"),
        ("next_retry_at", "TEXT NOT NULL DEFAULT ''"),
    ],
    "messages": [
        ("retry_count", "INTEGER NOT NULL DEFAULT 0"),
        ("next_retry_at", "TEXT NOT NULL DEFAULT ''"),
    ],
    "approvals": [
        ("nonce", "TEXT NOT NULL DEFAULT ''"),
        ("request_hash", "TEXT NOT NULL DEFAULT ''"),
        ("expires_at", "TEXT NOT NULL DEFAULT ''"),
        ("initiator_sig", "TEXT NOT NULL DEFAULT ''"),
        ("first_sig", "TEXT NOT NULL DEFAULT ''"),
        ("second_sig", "TEXT NOT NULL DEFAULT ''"),
        ("first_signer_pub", "TEXT NOT NULL DEFAULT ''"),
        ("second_signer_pub", "TEXT NOT NULL DEFAULT ''"),
        ("first_signer_device", "TEXT NOT NULL DEFAULT ''"),
        ("second_signer_device", "TEXT NOT NULL DEFAULT ''"),
        ("initiator_signer_pub", "TEXT NOT NULL DEFAULT ''"),
        ("initiator_signer_device", "TEXT NOT NULL DEFAULT ''"),
    ],
    "audit_logs": [
        ("event_id", "TEXT NOT NULL DEFAULT ''"),
        ("event_type", "TEXT NOT NULL DEFAULT ''"),
        ("actor_user_id", "INTEGER"),
        ("actor_device_id", "TEXT NOT NULL DEFAULT ''"),
        ("outcome", "TEXT NOT NULL DEFAULT ''"),
        ("correlation_id", "TEXT NOT NULL DEFAULT ''"),
        ("prev_hash", "TEXT NOT NULL DEFAULT ''"),
        ("event_hash", "TEXT NOT NULL DEFAULT ''"),
    ],
}

INDEXES = [
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_approvals_nonce ON approvals(nonce) WHERE nonce <> ''",
    "CREATE INDEX IF NOT EXISTS ix_approvals_status ON approvals(status)",
    "CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions(user_id)",
    "CREATE INDEX IF NOT EXISTS ix_mfa_recovery_user ON mfa_recovery_codes(user_id)",
    "CREATE INDEX IF NOT EXISTS ix_login_attempts_identifier_created ON login_attempts(identifier, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_login_attempts_user_created ON login_attempts(user_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_sync_outbox_target_state ON sync_outbox(target_device_id, state)",
    "CREATE INDEX IF NOT EXISTS ix_sync_outbox_event ON sync_outbox(event_id)",
    "CREATE INDEX IF NOT EXISTS ix_devices_identity ON devices(identity_id)",
    "CREATE INDEX IF NOT EXISTS ix_messages_user_peer ON messages(user_id, peer_device_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_event_id ON audit_logs(event_id) WHERE event_id <> ''",
]


def _cols(bind, table: str) -> set[str]:
    return {row[1] for row in bind.exec_driver_sql(f"PRAGMA table_info({table})").fetchall()}


def _backfill_audit_chain(bind) -> None:
    """Seal legacy rows into a valid hash chain before append-only triggers exist."""
    from fileshare.security.audit_integrity import GENESIS_HASH, compute_event_hash

    rows = bind.exec_driver_sql(
        "SELECT id, actor, category, action, detail, severity, created_at, event_id, event_type, "
        "actor_user_id, actor_device_id, outcome, correlation_id, prev_hash, event_hash "
        "FROM audit_logs ORDER BY id ASC"
    ).fetchall()
    prev = GENESIS_HASH
    for r in rows:
        row = dict(r._mapping)
        event_id = row["event_id"] or str(uuid.uuid4())
        row.update(
            event_id=event_id,
            event_type=row["event_type"] or (row["category"] or "System").lower().replace(" ", "_"),
            actor_user_id=row["actor_user_id"],
            actor_device_id=row["actor_device_id"] or "",
            outcome=row["outcome"] or (row["severity"] or "Info"),
            correlation_id=row["correlation_id"] or "",
            prev_hash=prev,
        )
        event_hash = compute_event_hash(row, prev)
        bind.exec_driver_sql(
            "UPDATE audit_logs SET event_id=?, event_type=?, actor_device_id=?, outcome=?, "
            "correlation_id=?, prev_hash=?, event_hash=? WHERE id=?",
            (event_id, row["event_type"], row["actor_device_id"], row["outcome"],
             row["correlation_id"], prev, event_hash, row["id"]),
        )
        prev = event_hash


def upgrade() -> None:
    bind = op.get_bind()
    # SQLite cannot toggle foreign keys inside a transaction; legacy v2 tables had
    # no foreign keys, so the pragmatic order is: create, alter, index, backfill, trigger.
    for ddl in BASE_TABLES:
        bind.exec_driver_sql(ddl)
    for ddl in NEW_TABLES:
        bind.exec_driver_sql(ddl)
    for table, columns in LEGACY_COLUMNS.items():
        existing = _cols(bind, table)
        for name, ddl in columns:
            if name not in existing:
                bind.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
    # Preserve useful labels from the old compact transfer/message records.
    if "peer" in _cols(bind, "transfers"):
        bind.exec_driver_sql(
            "UPDATE transfers SET peer_name=COALESCE(NULLIF(peer_name,''), peer), "
            "size_bytes=CASE WHEN size_bytes=0 THEN COALESCE(size,0) ELSE size_bytes END "
            "WHERE peer_name='' OR size_bytes=0"
        )
    if "peer" in _cols(bind, "messages"):
        bind.exec_driver_sql(
            "UPDATE messages SET peer_name=COALESCE(NULLIF(peer_name,''), peer) "
            "WHERE peer_name=''"
        )
    for table, columns in ADDED_COLUMNS.items():
        existing = _cols(bind, table)
        for name, ddl in columns:
            if name not in existing:
                bind.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
    _backfill_audit_chain(bind)
    for ddl in INDEXES:
        bind.exec_driver_sql(ddl)
    # Append-only enforcement: audit rows can be inserted but never updated/deleted
    # through normal application database paths.
    bind.exec_driver_sql("DROP TRIGGER IF EXISTS audit_logs_no_update")
    bind.exec_driver_sql("DROP TRIGGER IF EXISTS audit_logs_no_delete")
    bind.exec_driver_sql(
        "CREATE TRIGGER audit_logs_no_update BEFORE UPDATE ON audit_logs "
        "BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END"
    )
    bind.exec_driver_sql(
        "CREATE TRIGGER audit_logs_no_delete BEFORE DELETE ON audit_logs "
        "BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END"
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.exec_driver_sql("DROP TRIGGER IF EXISTS audit_logs_no_update")
    bind.exec_driver_sql("DROP TRIGGER IF EXISTS audit_logs_no_delete")
    for table in ("sync_state", "sync_inbox", "sync_outbox", "synchronization_events",
                  "peer_identities", "device_identities", "login_attempts",
                  "mfa_recovery_codes", "mfa_credentials", "sessions"):
        bind.exec_driver_sql(f"DROP TABLE IF EXISTS {table}")
    # SQLite columns added to existing tables are intentionally left in place to
    # avoid destructive table rebuilds of user data.
