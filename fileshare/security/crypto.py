"""Cryptographic primitives and Windows DPAPI secret protection.

Only vetted primitives from the ``cryptography`` library and the Windows
DPAPI API are used. No custom cryptographic algorithms are implemented here.
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
from ctypes import wintypes
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..config import APP_DIR

KEY_DIR = Path(os.environ.get("FILESHARE_KEY_DIR", str(APP_DIR / "keys")))
KEY_DIR.mkdir(parents=True, exist_ok=True)


# ------------------------------------------------------------------ encoding
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON used for signatures, hashes and audit records."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# --------------------------------------------------------------------- DPAPI
class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _blob(data: bytes) -> tuple[_DataBlob, ctypes.Array]:
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf


def dpapi_available() -> bool:
    return os.name == "nt"


def dpapi_protect(data: bytes, description: str = "Bluetooth Desktop FileShare secret") -> bytes:
    """Encrypt bytes for the current Windows user with DPAPI (CRYPTPROTECT_UI_FORBIDDEN)."""
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is required to protect application secrets.")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob), wintypes.LPCWSTR, ctypes.POINTER(_DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    in_blob, _in_buf = _blob(data)
    out_blob = _DataBlob()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob), description, None, None, None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(ctypes.get_last_error(), "Windows DPAPI protection failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(blob: bytes) -> bytes:
    """Decrypt a DPAPI blob created by the current Windows user."""
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is required to unprotect application secrets.")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(_DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    in_blob, _in_buf = _blob(blob)
    out_blob = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0x01, ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(ctypes.get_last_error(), "Windows DPAPI unprotect failed (different Windows user or tampered data).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


# ------------------------------------------------------------- key management
def generate_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def private_key_raw(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def public_key_raw(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def load_signing_key(raw: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(raw)


def sign_bytes(private_key: Ed25519PrivateKey, data: bytes) -> str:
    return b64e(private_key.sign(data))


def verify_signature(public_key_b64: str, data: bytes, signature_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(b64d(public_key_b64))
        pub.verify(b64d(signature_b64), data)
        return True
    except Exception:
        return False


# ------------------------------------------------------- ephemeral ECDH/AEAD
def generate_ephemeral_x25519() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def ephemeral_public_raw(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def derive_session_keys(shared_secret: bytes, transcript_hash: bytes) -> tuple[bytes, bytes]:
    """HKDF-SHA256 derive two directional AES-256-GCM keys from X25519 output."""
    material = HKDF(
        algorithm=hashes.SHA256(), length=64, salt=transcript_hash,
        info=b"FileShare/protocol-v3/session-keys",
    ).derive(shared_secret)
    return material[:32], material[32:]


def exchange_x25519(private_key: X25519PrivateKey, peer_public_raw: bytes) -> bytes:
    return private_key.exchange(X25519PublicKey.from_public_bytes(peer_public_raw))


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
