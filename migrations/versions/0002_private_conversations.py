"""Model account-owned conversations and link transfer conversations.

Revision ID: 0002_private_conversations
Revises: 0001_security_foundation
"""
from __future__ import annotations

import uuid

from alembic import op

revision = "0002_private_conversations"
down_revision = "0001_security_foundation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    approval_cols = {row[1] for row in bind.exec_driver_sql("PRAGMA table_info(approvals)")}
    if "initiator_signed_at" not in approval_cols:
        bind.exec_driver_sql("ALTER TABLE approvals ADD COLUMN initiator_signed_at TEXT NOT NULL DEFAULT ''")
    bind.exec_driver_sql("UPDATE approvals SET initiator_signed_at=first_approved_at "
                         "WHERE initiator_signed_at='' AND initiator_sig<>''")
    # Keep one active primary admin. Prefer an already-labelled primary, then
    # the oldest active administrator; retain demoted accounts and their data.
    active_admins = bind.exec_driver_sql(
        "SELECT id,admin_title FROM users WHERE role='Administrator' AND status='Active' ORDER BY id"
    ).fetchall()
    if active_admins:
        primary = next((row[0] for row in active_admins if row[1] == "Primary Administrator"), active_admins[0][0])
        demoted_ids = [row[0] for row in active_admins if row[0] != primary]
        bind.exec_driver_sql(
            "UPDATE users SET role='Regular User',admin_title='' WHERE role='Administrator' AND status='Active' AND id<>?",
            (primary,),
        )
        bind.exec_driver_sql(
            "UPDATE users SET admin_title='Primary Administrator' WHERE id=?", (primary,)
        )
        for user_id in demoted_ids:
            bind.exec_driver_sql("UPDATE devices SET role='Regular User' WHERE user_id=?", (user_id,))
            bind.exec_driver_sql("UPDATE sessions SET revoked_at=datetime('now') WHERE user_id=? AND revoked_at=''",
                                 (user_id,))
    # Pending legacy two-person approvals must not execute under the new policy.
    # Preserve their rows and payloads as expired history; valid pending requests
    # that already carry current request binding stay reviewable.
    bind.exec_driver_sql(
        "UPDATE approvals SET status='Expired',resolved_at=datetime('now'), "
        "details=details || ' [Closed during single-administrator migration: legacy request lacked current signed request binding.]' "
        "WHERE status IN ('Pending First Approval','Pending Second Approval') "
        "AND (nonce='' OR request_hash='' OR expires_at='')"
    )
    bind.exec_driver_sql(
        "UPDATE approvals SET status='Expired',resolved_at=datetime('now'), "
        "details=details || ' [Closed during single-administrator migration: legacy two-step request was not reinterpreted. Submit a new request.]' "
        "WHERE status='Pending Second Approval'"
    )
    bind.exec_driver_sql("""
        CREATE TABLE conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_user_id INTEGER NOT NULL,
            owner_device_id TEXT NOT NULL DEFAULT '',
            peer_user_id INTEGER,
            peer_device_id INTEGER,
            kind TEXT NOT NULL DEFAULT 'direct',
            transfer_id INTEGER,
            transfer_token TEXT NOT NULL DEFAULT '',
            title TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(owner_user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(peer_user_id) REFERENCES users(id) ON DELETE SET NULL,
            FOREIGN KEY(peer_device_id) REFERENCES devices(id) ON DELETE SET NULL,
            FOREIGN KEY(transfer_id) REFERENCES transfers(id) ON DELETE CASCADE,
            UNIQUE(transfer_id)
        )
    """)
    cols = {row[1] for row in bind.exec_driver_sql("PRAGMA table_info(messages)")}
    additions = (
        ("conversation_id", "INTEGER"),
        ("sender_user_id", "INTEGER"),
        ("recipient_user_id", "INTEGER"),
        ("sender_device_identity", "TEXT NOT NULL DEFAULT ''"),
        ("transport_id", "TEXT NOT NULL DEFAULT ''"),
    )
    for name, ddl in additions:
        if name not in cols:
            bind.exec_driver_sql(f"ALTER TABLE messages ADD COLUMN {name} {ddl}")
    transfer_cols = {row[1] for row in bind.exec_driver_sql("PRAGMA table_info(transfers)")}
    if "conversation_id" not in transfer_cols:
        bind.exec_driver_sql("ALTER TABLE transfers ADD COLUMN conversation_id INTEGER")
    if "transfer_token" not in transfer_cols:
        bind.exec_driver_sql("ALTER TABLE transfers ADD COLUMN transfer_token TEXT NOT NULL DEFAULT ''")
    for transfer_id, in bind.exec_driver_sql("SELECT id FROM transfers WHERE transfer_token='' OR transfer_token IS NULL").fetchall():
        bind.exec_driver_sql("UPDATE transfers SET transfer_token=? WHERE id=?", (uuid.uuid4().hex, transfer_id))

    # Backfill each existing account/device thread without changing message content.
    rows = bind.exec_driver_sql(
        "SELECT m.user_id,m.peer_device_id,MIN(m.peer_name),MIN(m.created_at),MAX(m.created_at) "
        "FROM messages m JOIN users u ON u.id=m.user_id GROUP BY m.user_id,m.peer_device_id"
    ).fetchall()
    for owner_id, peer_device_id, peer_name, created, updated in rows:
        dev = bind.exec_driver_sql(
            "SELECT user_id FROM devices WHERE id=?", (peer_device_id,)
        ).fetchone() if peer_device_id is not None else None
        valid_peer_device_id = peer_device_id if dev else None
        cur = bind.exec_driver_sql(
            "INSERT INTO conversations(owner_user_id,owner_device_id,peer_user_id,peer_device_id,kind,title,created_at,updated_at) "
            "VALUES(?, '', ?, ?, 'direct', ?, ?, ?)",
            (owner_id, dev[0] if dev else None, valid_peer_device_id, peer_name or "", created, updated),
        )
        cid = cur.lastrowid
        bind.exec_driver_sql(
            "UPDATE messages SET conversation_id=?, sender_user_id=CASE WHEN direction='out' THEN user_id ELSE ? END, "
            "recipient_user_id=CASE WHEN direction='out' THEN ? ELSE user_id END "
            "WHERE user_id=? AND peer_device_id IS ?",
            (cid, dev[0] if dev else None, dev[0] if dev else None, owner_id, peer_device_id),
        )

    # Give every existing transfer its own conversation. Old transfer notes stay on
    # the transfer; they are not silently turned into chat messages.
    transfers = bind.exec_driver_sql(
        "SELECT t.id,t.user_id,t.peer_device_id,t.peer_name,t.created_at,t.updated_at,t.transfer_token "
        "FROM transfers t JOIN users u ON u.id=t.user_id"
    ).fetchall()
    for tid, owner_id, peer_device_id, peer_name, created, updated, transfer_token in transfers:
        dev = bind.exec_driver_sql(
            "SELECT user_id FROM devices WHERE id=?", (peer_device_id,)
        ).fetchone() if peer_device_id is not None else None
        valid_peer_device_id = peer_device_id if dev else None
        cur = bind.exec_driver_sql(
            "INSERT INTO conversations(owner_user_id,peer_user_id,peer_device_id,kind,transfer_id,transfer_token,title,created_at,updated_at) "
            "VALUES(?,?,?,'transfer',?,?, ?,?,?)",
            (owner_id, dev[0] if dev else None, valid_peer_device_id, tid,
             transfer_token, f"Transfer: {peer_name or 'Bluetooth contact'}", created, updated or created),
        )
        bind.exec_driver_sql("UPDATE transfers SET conversation_id=? WHERE id=?", (cur.lastrowid, tid))

    bind.exec_driver_sql(
        "CREATE INDEX ix_conversations_owner_updated ON conversations(owner_user_id,updated_at)"
    )
    bind.exec_driver_sql("CREATE UNIQUE INDEX uq_direct_conversation_owner_peer "
                         "ON conversations(owner_user_id,peer_device_id) "
                         "WHERE kind='direct' AND peer_device_id IS NOT NULL")
    bind.exec_driver_sql("CREATE UNIQUE INDEX uq_conversation_transfer_token "
                         "ON conversations(owner_user_id,transfer_token) "
                         "WHERE kind='transfer' AND transfer_token<>''")
    bind.exec_driver_sql("CREATE UNIQUE INDEX uq_transfers_transfer_token ON transfers(user_id,direction,transfer_token) "
                         "WHERE transfer_token<>''")
    bind.exec_driver_sql(
        "CREATE UNIQUE INDEX uq_messages_transport_origin ON messages(sender_device_identity,transport_id,direction) "
        "WHERE sender_device_identity<>'' AND transport_id<>''"
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.exec_driver_sql("DROP INDEX IF EXISTS uq_messages_transport_origin")
    bind.exec_driver_sql("DROP INDEX IF EXISTS uq_direct_conversation_owner_peer")
    bind.exec_driver_sql("DROP INDEX IF EXISTS uq_conversation_transfer_token")
    bind.exec_driver_sql("DROP INDEX IF EXISTS uq_transfers_transfer_token")
    bind.exec_driver_sql("DROP INDEX IF EXISTS ix_conversations_owner_updated")
    bind.exec_driver_sql("DROP TABLE IF EXISTS conversations")
    # Keep additive message/transfer columns to avoid destroying user data.
