"""Security package: password hashing, cryptography, key protection, file scanning.

This package replaces the original single ``security.py`` module while preserving
its public helpers (``hash_password``, ``verify_password``, ``sha256_file``,
``defender_status`` and ``scan_file``) so existing pages keep working.
"""
from .crypto import (
    b64d,
    b64e,
    canonical_json,
    dpapi_protect,
    dpapi_unprotect,
    dpapi_available,
    KEY_DIR,
    generate_signing_key,
    load_signing_key,
    private_key_raw,
    public_key_raw,
    sign_bytes,
    verify_signature,
    generate_ephemeral_x25519,
    ephemeral_public_raw,
    derive_session_keys,
    exchange_x25519,
    aes_gcm_encrypt,
    aes_gcm_decrypt,
)
from .passwords import (
    ARGON2_PARAMS,
    PBKDF2_ITERATIONS,
    estimate_strength,
    hash_password,
    needs_rehash,
    password_policy_errors,
    verify_password,
)
from .file_scanner import (
    MAX_FILE_SIZE_DEFAULT,
    defender_status,
    find_mpcmdrun,
    inspect_received_file,
    scan_file,
    sha256_file,
    validate_incoming_metadata,
)

__all__ = [
    "ARGON2_PARAMS", "PBKDF2_ITERATIONS", "hash_password", "verify_password",
    "needs_rehash", "password_policy_errors", "estimate_strength",
    "sha256_file", "defender_status", "scan_file", "find_mpcmdrun",
    "validate_incoming_metadata", "inspect_received_file", "MAX_FILE_SIZE_DEFAULT",
    "b64e", "b64d", "canonical_json", "dpapi_protect", "dpapi_unprotect",
    "dpapi_available", "KEY_DIR", "generate_signing_key", "load_signing_key",
    "private_key_raw", "public_key_raw", "sign_bytes", "verify_signature",
    "generate_ephemeral_x25519", "ephemeral_public_raw", "derive_session_keys",
    "exchange_x25519", "aes_gcm_encrypt", "aes_gcm_decrypt",
]
