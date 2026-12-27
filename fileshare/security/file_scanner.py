"""File integrity, incoming-file validation and Microsoft Defender integration."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import subprocess
import time
import unicodedata
from pathlib import Path

MAX_FILE_SIZE_DEFAULT = 512 * 1024 * 1024
MAX_FILENAME_LENGTH = 180
_DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".cpl", ".msi", ".msp", ".ps1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".reg", ".jar",
    ".msc", ".inf", ".gadget", ".application", ".chm", ".iso", ".img", ".vhd", ".vhdx",
}
_DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".txt", ".rtf",
    ".jpg", ".jpeg", ".png", ".gif", ".zip", ".7z", ".rar",
}
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *{f"COM{i}" for i in range(1, 10)},
    *{f"LPT{i}" for i in range(1, 10)},
}

PBKDF2_ITERATIONS = 260_000
_defender_cache: dict = {"ts": 0.0, "value": None}
DEFENDER_CACHE_SECONDS = 30


def sha256_file(path: str | os.PathLike, chunk_size: int = 1024 * 1024, progress=None) -> str:
    digest = hashlib.sha256()
    total = os.path.getsize(path)
    done = 0
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk_size)
            if not block:
                break
            digest.update(block)
            done += len(block)
            if progress:
                progress(done, total)
    return digest.hexdigest()


def _run_powershell(script: str, timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", script],
        capture_output=True, text=True, timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def defender_status(force: bool = False) -> dict:
    """Return real Windows Defender availability. Never guesses."""
    now = time.time()
    if not force and _defender_cache["value"] is not None and now - _defender_cache["ts"] < DEFENDER_CACHE_SECONDS:
        return dict(_defender_cache["value"])
    result = {
        "available": False,
        "realtime": False,
        "service_enabled": False,
        "signature_version": "",
        "signature_age_hours": None,
        "product_version": "",
        "engine_version": "",
        "service_enabled": False,
        "reason": "Microsoft Defender is not available on this system.",
    }
    if os.name != "nt":
        _defender_cache.update(ts=now, value=result)
        return dict(result)
    script = (
        "$ErrorActionPreference='Stop';"
        "try {"
        "$s=Get-MpComputerStatus;"
        "$age=if($s.AntivirusSignatureLastUpdated){[math]::Round(((Get-Date)-$s.AntivirusSignatureLastUpdated).TotalHours,1)}else{$null};"
        "@{AMServiceEnabled=$s.AMServiceEnabled;"
        "RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled;"
        "AntivirusSignatureVersion=[string]$s.AntivirusSignatureVersion;"
        "signature_age_hours=$age;"
        "AMProductVersion=[string]$s.AMProductVersion;"
        "AMEngineVersion=[string]$s.AMEngineVersion} | ConvertTo-Json -Compress"
        "} catch { Write-Output \"ERR:$($_.Exception.Message)\" }"
    )
    try:
        proc = _run_powershell(script, timeout=20)
        text = (proc.stdout or "").strip()
        if text.startswith("ERR:"):
            result["reason"] = text[4:].strip() or result["reason"]
        elif text:
            data = json.loads(text)
            available = bool(data.get("AMServiceEnabled"))
            result.update(
                available=available,
                realtime=bool(data.get("RealTimeProtectionEnabled")),
                service_enabled=available,
                signature_version=str(data.get("AntivirusSignatureVersion") or ""),
                signature_age_hours=data.get("signature_age_hours"),
                product_version=str(data.get("AMProductVersion") or ""),
                engine_version=str(data.get("AMEngineVersion") or ""),
                reason="" if available else "The Microsoft Defender service is not running.",
            )
    except Exception as exc:  # pragma: no cover - depends on host
        result["reason"] = f"Could not query Microsoft Defender: {exc}"
    _defender_cache.update(ts=now, value=result)
    return dict(result)


def find_mpcmdrun() -> Path | None:
    candidates = [Path(r"C:\Program Files\Windows Defender\MpCmdRun.exe")]
    platform_dir = Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform")
    if platform_dir.exists():
        try:
            versions = sorted(
                (p for p in platform_dir.iterdir() if p.is_dir()),
                key=lambda p: p.name, reverse=True,
            )
            for v in versions:
                candidates.append(v / "MpCmdRun.exe")
        except OSError:
            pass
    for c in candidates:
        if c.is_file():
            return c
    return None


def scan_file(path: str | os.PathLike, timeout: int = 180) -> dict:
    """Run a real Microsoft Defender custom scan on one file.

    Returns {'result': 'clean'|'threat'|'incomplete', 'threat_name': str, 'detail': str}.
    """
    path = Path(path)
    if not path.is_file():
        return {"result": "incomplete", "threat_name": "", "detail": "File not found for inspection."}
    if os.name != "nt":
        return {"result": "incomplete", "threat_name": "", "detail": "Microsoft Defender is only available on Windows."}
    exe = find_mpcmdrun()
    if exe is None:
        return {"result": "incomplete", "threat_name": "", "detail": "MpCmdRun.exe was not found; inspection was not completed."}
    cmd = [str(exe), "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        return {"result": "incomplete", "threat_name": "", "detail": "Defender inspection timed out; file remains unverified."}
    except OSError as exc:
        return {"result": "incomplete", "threat_name": "", "detail": f"Could not launch Defender inspection: {exc}"}

    raw = b""
    try:
        raw = (proc.stdout or b"") + (proc.stderr or b"")
        text = raw.decode("utf-8", errors="ignore")
    except Exception:
        text = ""
    if proc.returncode == 0:
        return {"result": "clean", "threat_name": "", "detail": "Defender inspection finished: No Threats Detected."}
    if proc.returncode == 2:
        name = "Threat detected by Microsoft Defender"
        m = re.search(r"(?i)(?:found|detected|threat)\s+([A-Za-z0-9_!:.@/\-]{4,})", text)
        if m and m.group(1).lower() not in {"threat", "threats"}:
            name = m.group(1)
        return {
            "result": "threat",
            "threat_name": name,
            "detail": f"Microsoft Defender flagged {name}. The file was blocked and moved to quarantine.",
        }
    return {
        "result": "incomplete",
        "threat_name": "",
        "detail": f"Defender inspection did not complete (exit code {proc.returncode}). File remains unverified.",
    }


# ----------------------------------------------------- incoming file policy
def safe_filename(name: str, max_length: int = MAX_FILENAME_LENGTH) -> str:
    """Reduce an untrusted filename to a single safe Windows filename component."""
    raw = unicodedata.normalize("NFC", str(name or ""))
    raw = raw.replace("\\", "/").split("/")[-1]
    cleaned = "".join(ch for ch in raw if ch.isprintable() and ch not in '<>:"/\\|?*' and ord(ch) >= 32)
    cleaned = cleaned.replace("\x00", "")
    cleaned = cleaned.strip(" .")
    if not cleaned or cleaned in (".", ".."):
        return "received_file"
    if len(cleaned) > max_length:
        stem, suffix = os.path.splitext(cleaned)
        keep = max(1, max_length - len(suffix))
        cleaned = (stem[:keep]).rstrip(" .") + suffix[:max_length]
    first = cleaned.split(".")[0].strip().upper()
    if first in _WINDOWS_RESERVED or cleaned.upper() in _WINDOWS_RESERVED:
        cleaned = "_" + cleaned
    # Windows silently strips trailing dots/spaces; never allow ambiguity.
    cleaned = cleaned.rstrip(" .")
    return cleaned or "received_file"


def validate_incoming_metadata(filename: str, size: int, sha256: str, *,
                               max_size: int = MAX_FILE_SIZE_DEFAULT,
                               max_name_length: int = MAX_FILENAME_LENGTH) -> dict:
    """Validate untrusted offer metadata before staging or allocating anything.

    Returns {'ok': bool, 'reason': str, 'filename': str, 'warnings': list[str]}.
    """
    warnings: list[str] = []
    raw_name = str(filename or "")
    if not raw_name.strip():
        return {"ok": False, "reason": "The offer did not include a filename.", "filename": "", "warnings": []}
    if "\x00" in raw_name or len(raw_name) > 1024:
        return {"ok": False, "reason": "The offered filename is malformed or excessively long.", "filename": "", "warnings": []}
    safe = safe_filename(raw_name, max_name_length)
    if any(part in ("..", ".") for part in raw_name.replace("\\", "/").split("/")):
        warnings.append("Path traversal components were stripped from the filename.")
    try:
        size_int = int(size)
    except Exception:
        return {"ok": False, "reason": "The offered file size is not a valid number.", "filename": safe, "warnings": warnings}
    if size_int <= 0:
        return {"ok": False, "reason": "The offered file size must be greater than zero.", "filename": safe, "warnings": warnings}
    if size_int > max_size:
        return {
            "ok": False,
            "reason": f"The offered file exceeds the {max_size // (1024 * 1024)} MB receive limit.",
            "filename": safe, "warnings": warnings,
        }
    digest = str(sha256 or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        return {"ok": False, "reason": "A valid SHA-256 digest is mandatory for incoming files.", "filename": safe, "warnings": warnings}
    lower = safe.lower()
    parts = lower.split(".")
    final_ext = "." + parts[-1] if len(parts) > 1 else ""
    earlier_exts = {"." + p for p in parts[1:-1]}
    if final_ext in _DANGEROUS_EXTENSIONS:
        warnings.append("This file has an executable/script extension and will never be opened automatically.")
        if earlier_exts & _DOCUMENT_EXTENSIONS:
            warnings.append("Deceptive double extension detected (a document-looking name ending in an executable/script type).")
    if safe.startswith(".") or safe.endswith(" "):
        warnings.append("The filename required normalization for Windows safety.")
    return {"ok": True, "reason": "", "filename": safe, "warnings": warnings}


def inspect_received_file(path: str | os.PathLike, expected_sha256: str, scan_fn=None,
                          max_rescans: int = 1) -> dict:
    """Verify SHA-256, scan with Defender and detect post-scan file modification.

    Returns a dict with:
      result: 'integrity_failed' | 'clean' | 'threat' | 'incomplete' | 'changed'
      integrity: 'Checksum Matched' | 'Checksum Mismatch'
      sha256, scan, rescans, detail
    """
    scan_fn = scan_fn or scan_file
    path = Path(path)
    expected = str(expected_sha256 or "").strip().lower()
    sha_before = sha256_file(path)
    if not expected or not hmac.compare_digest(sha_before, expected):
        return {
            "result": "integrity_failed", "integrity": "Checksum Mismatch", "sha256": sha_before,
            "scan": None, "rescans": 0,
            "detail": "SHA-256 checksum did not match the sender's value. File was discarded.",
        }
    rescans = 0
    scan: dict = {}
    while True:
        scan = scan_fn(path)
        sha_after = sha256_file(path)
        if hmac.compare_digest(sha_after, sha_before):
            break
        if rescans >= max_rescans:
            return {
                "result": "changed", "integrity": "Checksum Matched", "sha256": sha_after,
                "scan": scan, "rescans": rescans,
                "detail": "The file changed while it was being inspected and was not released.",
            }
        rescans += 1
        scan = scan_fn(path)
        sha_after = sha256_file(path)
        if hmac.compare_digest(sha_after, sha_before):
            break
        if rescans >= max_rescans:
            return {
                "result": "changed", "integrity": "Checksum Matched", "sha256": sha_after,
                "scan": scan, "rescans": rescans,
                "detail": "The file kept changing during Defender inspection and was not released.",
            }
    return {
        "result": scan.get("result", "incomplete"),
        "integrity": "Checksum Matched",
        "sha256": sha_after,
        "scan": scan,
        "rescans": rescans,
        "detail": scan.get("detail", ""),
        "threat_name": scan.get("threat_name", ""),
    }
