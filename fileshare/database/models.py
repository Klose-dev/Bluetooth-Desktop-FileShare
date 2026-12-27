"""SQLAlchemy metadata for the v3 security schema.

The application's legacy data-access facade (``fileshare.db.DB``) keeps its
parameterized SQL API, while SQLAlchemy supplies engine/pool/transaction
management and these table definitions document and model the schema for
repositories, Alembic migrations and tooling.
"""
from __future__ import annotations

from sqlalchemy import (
    BLOB, Column, ForeignKey, Index, Integer, MetaData, String, Table, Text, UniqueConstraint,
)

metadata = MetaData()

users = Table(
    "users", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("name", String, nullable=False),
    Column("username", String, nullable=False, unique=True),
    Column("email", String, nullable=False, unique=True),
    Column("password_hash", String, nullable=False),
    Column("salt", String, nullable=False, default=""),
    Column("role", String, nullable=False, default="Regular User"),
    Column("admin_title", String, nullable=False, default=""),
    Column("status", String, nullable=False, default="Pending"),
    Column("computer_name", String, nullable=False, default=""),
    Column("created_at", String, nullable=False),
    Column("failed_attempts", Integer, nullable=False, default=0),
    Column("locked_until", String, nullable=False, default=""),
    Column("lockout_count", Integer, nullable=False, default=0),
    Column("last_login_at", String, nullable=False, default=""),
    Column("credential_version", Integer, nullable=False, default=1),
    Column("updated_at", String, nullable=False, default=""),
)

devices = Table(
    "devices", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("user_id", Integer),
    Column("name", String, nullable=False),
    Column("owner_name", String, nullable=False, default=""),
    Column("role", String, nullable=False, default="Regular User"),
    Column("address", String, nullable=False, default=""),
    Column("device_id", String, nullable=False, default=""),
    Column("trusted", Integer, nullable=False, default=0),
    Column("authorized", Integer, nullable=False, default=0),
    Column("online", Integer, nullable=False, default=0),
    Column("last_seen", String, nullable=False, default=""),
    Column("notes", String, nullable=False, default=""),
    Column("created_at", String, nullable=False),
    Column("identity_id", String, nullable=False, default=""),
    Column("public_key", String, nullable=False, default=""),
    Column("revoked_at", String, nullable=False, default=""),
    Column("updated_at", String, nullable=False, default=""),
)

approvals = Table(
    "approvals", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("request_type", String, nullable=False),
    Column("requester", String, nullable=False),
    Column("requester_user_id", Integer),
    Column("target", String, nullable=False, default=""),
    Column("details", String, nullable=False, default=""),
    Column("initiator_admin_id", Integer),
    Column("first_admin_id", Integer),
    Column("first_approved_at", String, nullable=False, default=""),
    Column("second_admin_id", Integer),
    Column("second_approved_at", String, nullable=False, default=""),
    Column("status", String, nullable=False, default="Pending First Approval"),
    Column("payload", Text, nullable=False, default="{}"),
    Column("created_at", String, nullable=False),
    Column("resolved_at", String, nullable=False, default=""),
    Column("nonce", String, nullable=False, default=""),
    Column("request_hash", String, nullable=False, default=""),
    Column("expires_at", String, nullable=False, default=""),
    Column("initiator_sig", Text, nullable=False, default=""),
    Column("first_sig", Text, nullable=False, default=""),
    Column("second_sig", Text, nullable=False, default=""),
    Column("first_signer_pub", Text, nullable=False, default=""),
    Column("second_signer_pub", Text, nullable=False, default=""),
    Column("first_signer_device", String, nullable=False, default=""),
    Column("second_signer_device", String, nullable=False, default=""),
    Column("initiator_signer_pub", Text, nullable=False, default=""),
    Column("initiator_signer_device", String, nullable=False, default=""),
    Column("initiator_signed_at", String, nullable=False, default=""),
    UniqueConstraint("nonce", name="uq_approvals_nonce"),
)

audit_logs = Table(
    "audit_logs", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("actor", String, nullable=False),
    Column("category", String, nullable=False, default="System"),
    Column("action", String, nullable=False),
    Column("detail", Text, nullable=False, default=""),
    Column("severity", String, nullable=False, default="Info"),
    Column("created_at", String, nullable=False),
    Column("event_id", String, nullable=False, default=""),
    Column("event_type", String, nullable=False, default=""),
    Column("actor_user_id", Integer),
    Column("actor_device_id", String, nullable=False, default=""),
    Column("outcome", String, nullable=False, default=""),
    Column("correlation_id", String, nullable=False, default=""),
    Column("prev_hash", String, nullable=False, default=""),
    Column("event_hash", String, nullable=False, default=""),
)

sessions = Table(
    "sessions", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("token_hash", String, nullable=False, unique=True),
    Column("user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("created_at", String, nullable=False),
    Column("last_seen_at", String, nullable=False, default=""),
    Column("expires_at", String, nullable=False),
    Column("idle_expires_at", String, nullable=False, default=""),
    Column("revoked_at", String, nullable=False, default=""),
    Column("elevated_until", String, nullable=False, default=""),
    Column("device_id", String, nullable=False, default=""),
)

mfa_credentials = Table(
    "mfa_credentials", metadata,
    Column("user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("secret_enc", BLOB),
    Column("enabled", Integer, nullable=False, default=0),
    Column("enrolled_at", String, nullable=False, default=""),
    Column("last_used_step", Integer, nullable=False, default=0),
    Column("failed_attempts", Integer, nullable=False, default=0),
    Column("locked_until", String, nullable=False, default=""),
)

mfa_recovery_codes = Table(
    "mfa_recovery_codes", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("code_hash", String, nullable=False),
    Column("salt", String, nullable=False),
    Column("used_at", String, nullable=False, default=""),
    Column("created_at", String, nullable=False),
)

login_attempts = Table(
    "login_attempts", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("identifier", String, nullable=False),
    Column("user_id", Integer),
    Column("success", Integer, nullable=False, default=0),
    Column("reason", String, nullable=False, default=""),
    Column("event", String, nullable=False, default="login"),
    Column("created_at", String, nullable=False),
    Index("ix_login_attempts_identifier_created", "identifier", "created_at"),
    Index("ix_login_attempts_user_created", "user_id", "created_at"),
)

device_identities = Table(
    "device_identities", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("identity_id", String, nullable=False, unique=True),
    Column("device_id_display", String, nullable=False, default=""),
    Column("user_id", Integer),
    Column("computer_name", String, nullable=False, default=""),
    Column("public_key", Text, nullable=False),
    Column("private_key_ref", String, nullable=False),
    Column("created_at", String, nullable=False),
    Column("revoked_at", String, nullable=False, default=""),
    Column("last_seen_at", String, nullable=False, default=""),
)

peer_identities = Table(
    "peer_identities", metadata,
    Column("identity_id", String, primary_key=True),
    Column("public_key", Text, nullable=False),
    Column("device_name", String, nullable=False, default=""),
    Column("first_seen", String, nullable=False),
    Column("last_seen", String, nullable=False),
    Column("last_address", String, nullable=False, default=""),
    Column("note", String, nullable=False, default=""),
)

synchronization_events = Table(
    "synchronization_events", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("event_id", String, nullable=False, unique=True),
    Column("origin_device_id", String, nullable=False),
    Column("event_type", String, nullable=False),
    Column("aggregate_type", String, nullable=False),
    Column("aggregate_id", String, nullable=False),
    Column("version", Integer, nullable=False),
    Column("payload", Text, nullable=False, default="{}"),
    Column("signature", Text, nullable=False),
    Column("signer_public_key", Text, nullable=False, default=""),
    Column("created_at", String, nullable=False),
    Column("state", String, nullable=False, default="Recorded"),
)

sync_outbox = Table(
    "sync_outbox", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("event_id", String, ForeignKey("synchronization_events.event_id"), nullable=False),
    Column("target_device_id", String, nullable=False, default="*"),
    Column("state", String, nullable=False, default="Pending"),
    Column("attempts", Integer, nullable=False, default=0),
    Column("next_attempt_at", String, nullable=False, default=""),
    Column("created_at", String, nullable=False),
    Column("updated_at", String, nullable=False, default=""),
    Column("acked_at", String, nullable=False, default=""),
)

sync_inbox = Table(
    "sync_inbox", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("event_id", String, nullable=False, unique=True),
    Column("origin_device_id", String, nullable=False),
    Column("payload_hash", String, nullable=False, default=""),
    Column("received_at", String, nullable=False),
    Column("outcome", String, nullable=False, default="Applied"),
    Column("detail", String, nullable=False, default=""),
)

sync_state = Table(
    "sync_state", metadata,
    Column("aggregate_type", String, primary_key=True),
    Column("aggregate_id", String, primary_key=True),
    Column("version", Integer, nullable=False, default=0),
    Column("last_event_id", String, nullable=False, default=""),
    Column("state", String, nullable=False, default=""),
    Column("updated_at", String, nullable=False, default=""),
)

# Conversation ownership is local-account scoped. The SQLite Alembic migration
# owns legacy backfill; these definitions keep the current model discoverable.
conversations = Table(
    "conversations", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("owner_user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("owner_device_id", String, nullable=False, default=""),
    Column("peer_user_id", Integer, ForeignKey("users.id", ondelete="SET NULL")),
    Column("peer_device_id", Integer, ForeignKey("devices.id", ondelete="SET NULL")),
    Column("kind", String, nullable=False, default="direct"),
    Column("transfer_id", Integer, unique=True),
    Column("transfer_token", String, nullable=False, default=""),
    Column("title", String, nullable=False, default=""),
    Column("created_at", String, nullable=False),
    Column("updated_at", String, nullable=False),
    Index("ix_conversations_owner_updated", "owner_user_id", "updated_at"),
)

messages = Table(
    "messages", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("peer_device_id", Integer, ForeignKey("devices.id", ondelete="SET NULL")),
    Column("conversation_id", Integer, ForeignKey("conversations.id", ondelete="SET NULL")),
    Column("sender_user_id", Integer, ForeignKey("users.id", ondelete="SET NULL")),
    Column("recipient_user_id", Integer, ForeignKey("users.id", ondelete="SET NULL")),
    Column("sender_device_identity", String, nullable=False, default=""),
    Column("transport_id", String, nullable=False, default=""),
    Column("direction", String, nullable=False),
    Column("body", Text, nullable=False),
    Column("status", String, nullable=False, default="Delivered"),
    Column("read", Integer, nullable=False, default=1),
    Column("created_at", String, nullable=False),
    Column("delivered_at", String, nullable=False, default=""),
    Index("ix_messages_user_peer", "user_id", "peer_device_id"),
)
