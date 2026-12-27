"""Password hashing (Argon2id) with legacy PBKDF2 verification and strength policy.

Argon2id parameters were chosen at the OWASP minimum recommendation for an
interactive desktop login while keeping test-suite runtime reasonable on the
target workstation:

    memory_cost = 32 MiB (32768 KiB), time_cost = 2, parallelism = 2, hash_len = 32

Each password has a unique random 16-byte salt embedded by argon2-cffi. The
resulting PHC string (starting with ``$argon2id$``) is stored in
``users.password_hash``; ``users.salt`` is left empty for Argon2id records.

Legacy records from v2.x store hex PBKDF2-HMAC-SHA256 + a hex salt. They remain
verifiable and are transparently re-hashed to Argon2id after a successful login
(rehash-on-verify).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import string
from functools import lru_cache

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

PBKDF2_ITERATIONS = 260_000
ARGON2_PARAMS = {
    "time_cost": 2,
    "memory_cost": 32768,
    "parallelism": 2,
    "hash_len": 32,
    "salt_len": 16,
}
_hasher = PasswordHasher(type=Type.ID, **ARGON2_PARAMS)

MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 256

# Small offline list of commonly used / breached passwords. The application is
# fully offline; this list blocks the highest-frequency choices. It is not a
# substitute for an online breach check and this limitation is documented.
COMMON_PASSWORDS = {
    "password", "password1", "password123", "password1!", "passw0rd", "p@ssw0rd",
    "p@ssword1", "123456", "123456789", "12345678", "1234567890", "qwerty",
    "qwerty123", "qwertyuiop", "abc12345", "letmein123", "welcome123", "welcome1!",
    "admin1234", "administrator", "administrator1", "iloveyou", "dragon123",
    "monkey123", "football1", "baseball1", "sunshine1", "princess1", "trustno1",
    "changeme", "changeme1", "changeme123", "default123", "secret123", "test1234",
    "temp1234", "guest1234", "user1234", "user1234!", "winter2024", "summer2024",
    "spring2024", "autumn2024", "winter2025", "summer2025", "winter2026",
    "summer2026", "fileshare", "fileshare1", "fileshare123", "bluetooth1",
    "bluetooth123", "company123", "office123", "school123", "student123",
    "master123", "shadow123", "superman1", "batman123", "starwars1", "whatever1",
}


def _is_legacy(salt: str, stored: str) -> bool:
    return bool(salt) and not str(stored).startswith("$argon2") and len(str(stored)) == 64


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """Return ``(salt, digest)``. New hashes are Argon2id; salt is '' (embedded)."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")
    if len(password.encode("utf-8")) > MAX_PASSWORD_LENGTH * 4:
        raise ValueError("Password is too long.")
    return "", _hasher.hash(password)


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    """Verify a password against an Argon2id PHC string or a legacy PBKDF2 record."""
    if not isinstance(password, str) or not expected_hash:
        return False
    stored = str(expected_hash)
    if stored.startswith("$argon2"):
        try:
            return _hasher.verify(stored, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
    if _is_legacy(salt, stored):
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS
        ).hex()
        return hmac.compare_digest(digest, stored)
    return False


def needs_rehash(salt: str, stored: str) -> bool:
    if not str(stored).startswith("$argon2"):
        return True
    try:
        return _hasher.check_needs_rehash(stored)
    except Exception:
        return True


# ------------------------------------------------------------ strength policy
@lru_cache(maxsize=1)
def _common_words() -> tuple[str, ...]:
    return tuple(sorted(COMMON_PASSWORDS))


def _context_tokens(*context: str | None) -> set[str]:
    tokens: set[str] = set()
    for value in context:
        if not value:
            continue
        lower = str(value).strip().lower()
        if not lower:
            continue
        tokens.add(lower)
        local = lower.split("@")[0]
        if local:
            tokens.add(local)
        for part in local.replace("_", ".").replace("-", ".").split("."):
            if len(part) >= 3:
                tokens.add(part)
    return tokens


def estimate_strength(password: str, *context: str | None) -> dict:
    """Heuristic password-strength meter for UI feedback (not a policy bypass)."""
    pwd = password or ""
    n = len(pwd)
    has_lower = any(c.islower() for c in pwd)
    has_upper = any(c.isupper() for c in pwd)
    has_digit = any(c.isdigit() for c in pwd)
    has_special = any(not c.isalnum() for c in pwd)
    classes = sum((has_lower, has_upper, has_digit, has_special))
    if n == 0:
        return {"score": 0, "label": "Empty", "color": "#8EA5BF", "errors": ["Enter a password."]}
    errors = password_policy_errors(pwd, *context)
    score = 0
    if n >= MIN_PASSWORD_LENGTH:
        score += 1
    if n >= 14:
        score += 1
    if classes >= 3:
        score += 1
    if classes == 4:
        score += 1
    if not errors and n >= 14:
        score += 1
    score = min(5, score)
    if errors:
        label = "Weak" if n < MIN_PASSWORD_LENGTH or score <= 1 else "Rejected by policy"
        color = "#FF9C9C"
    elif score >= 5:
        label, color = "Very Strong", "#8BE0A4"
    elif score >= 4:
        label, color = "Strong", "#8BE0A4"
    elif score >= 3:
        label, color = "Good", "#BFD9FF"
    else:
        label, color = "Fair", "#FFD28A"
    return {"score": score, "label": label, "color": color, "errors": errors}


def password_policy_errors(password: str, *context: str | None) -> list[str]:
    """Backend password policy. Returns a list of human-readable violations."""
    pwd = password or ""
    errors: list[str] = []
    if len(pwd) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if len(pwd) > 128:
        errors.append("Password must not exceed 128 characters.")
    if not any(c.islower() for c in pwd):
        errors.append("Password must include a lowercase letter.")
    if not any(c.isupper() for c in pwd):
        errors.append("Password must include an uppercase letter.")
    if not any(c.isdigit() for c in pwd):
        errors.append("Password must include a number.")
    if not any(not c.isalnum() for c in pwd):
        errors.append("Password must include a symbol.")
    if any(c.isspace() for c in pwd):
        errors.append("Password must not contain spaces.")
    lowered = pwd.lower()
    stripped = "".join(ch for ch in lowered if ch in string.ascii_lowercase + string.digits)
    for common in _common_words():
        base = "".join(ch for ch in common if ch.isalnum())
        if len(base) >= 6 and stripped and base in stripped:
            errors.append("This password contains a commonly used or breached password pattern.")
            break
    # Repeated or sequential characters ("aaaa", "1234", "abcd").
    if any(ch * 4 in lowered for ch in set(lowered)):
        errors.append("Avoid repeating the same character four or more times.")
    for seq in ("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl"):
        for i in range(len(seq) - 3):
            chunk = seq[i:i + 4]
            if chunk in lowered or chunk[::-1] in lowered:
                errors.append("Avoid sequential keyboard or alphabet runs (for example 1234 or abcd).")
                break
        else:
            continue
        break
    tokens = _context_tokens(*context)
    compact_pwd = "".join(ch for ch in lowered if ch.isalnum())
    for token in tokens:
        compact = "".join(ch for ch in token if ch.isalnum())
        if len(compact) >= 4 and compact in compact_pwd:
            errors.append("Password must not contain your name, username or email address.")
            break
    # De-duplicate while preserving order.
    seen: set[str] = set()
    unique = []
    for err in errors:
        if err not in seen:
            seen.add(err)
            unique.append(err)
    return unique


def generate_recovery_code(length: int = 10) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    raw = "".join(secrets.choice(alphabet) for _ in range(length))
    return f"{raw[:5]}-{raw[5:]}"
