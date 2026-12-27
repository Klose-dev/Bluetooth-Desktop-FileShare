"""Tamper-evident audit hash chain (pure helpers, shared by migration and runtime)."""
from __future__ import annotations

import hashlib
import json

GENESIS_HASH = "0" * 64
HASHED_FIELDS = (
    "event_id", "event_type", "category", "action", "detail", "severity", "actor",
    "actor_user_id", "actor_device_id", "outcome", "correlation_id", "created_at", "prev_hash",
)


def compute_event_hash(row: dict, prev_hash: str) -> str:
    payload = {k: (row.get(k) if row.get(k) is not None else "") for k in HASHED_FIELDS}
    payload["prev_hash"] = prev_hash
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def verify_chain(rows: list[dict]) -> tuple[bool, int | None, str]:
    """rows must be ordered by id ascending. Returns (ok, broken_id, detail)."""
    prev = GENESIS_HASH
    for row in rows:
        if (row.get("prev_hash") or "") != prev:
            return False, row.get("id"), "Audit record previous-hash link does not match the preceding record."
        expected = compute_event_hash(row, prev)
        if (row.get("event_hash") or "") != expected:
            return False, row.get("id"), "Audit record content hash does not match its stored integrity hash."
        prev = expected
    return True, None, "Audit hash chain verified."
