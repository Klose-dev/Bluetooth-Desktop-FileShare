"""Alembic migration runner, SQLite backup/restore and integrity checks."""
from __future__ import annotations

import sqlite3
import sys
import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = PROJECT_ROOT / "migrations"


def alembic_config(db_path: Path | str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{Path(db_path).resolve().as_posix()}")
    cfg.print_stdout = False
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))
    return cfg


def run_migrations(db_path: Path | str) -> None:
    """Upgrade the SQLite database at db_path to the latest Alembic revision."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    cfg = alembic_config(path)
    if path.is_file() and path.stat().st_size:
        current = None
        conn = sqlite3.connect(str(path), timeout=20)
        try:
            has_version = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='alembic_version'"
            ).fetchone()
            if has_version:
                row = conn.execute("SELECT version_num FROM alembic_version LIMIT 1").fetchone()
                current = row[0] if row else None
        finally:
            conn.close()
        head = ScriptDirectory.from_config(cfg).get_current_head()
        if current != head:
            backup_database(path, backup_dir=path.parent / "backups", keep=7)
    command.upgrade(cfg, "head")


def database_integrity(db_path: Path | str) -> dict:
    """Run SQLite integrity and foreign-key checks on a database file."""
    path = Path(db_path)
    result = {"ok": True, "integrity": "", "foreign_key_errors": []}
    if not path.exists():
        return {"ok": False, "integrity": "Database file not found.", "foreign_key_errors": []}
    conn = sqlite3.connect(str(path), timeout=20)
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        integrity = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
        fk = conn.execute("PRAGMA foreign_key_check").fetchall()
        result["integrity"] = "; ".join(str(x) for x in integrity)
        result["foreign_key_errors"] = [tuple(r) for r in fk]
        result["ok"] = integrity == ["ok"] and not fk
    finally:
        conn.close()
    return result


def backup_database(db_path: Path | str, dest: Path | str | None = None,
                    backup_dir: Path | str | None = None, keep: int = 7) -> Path:
    """Create a consistent SQLite backup using the online backup API (WAL-safe)."""
    src_path = Path(db_path)
    if not src_path.exists():
        raise FileNotFoundError(f"Database not found: {src_path}")
    if dest is None:
        folder = Path(backup_dir) if backup_dir else src_path.parent / "backups"
        folder.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        dest_path = folder / f"{src_path.stem}-{stamp}.db"
    else:
        dest_path = Path(dest)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(str(src_path), timeout=20)
    dst = sqlite3.connect(str(dest_path))
    try:
        src.backup(dst)
        dst.commit()
    finally:
        dst.close()
        src.close()
    # Rotate automatic backups only (explicit destinations are never pruned).
    if dest is None:
        backups = sorted(dest_path.parent.glob(f"{src_path.stem}-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in backups[max(1, keep):]:
            try:
                old.unlink()
            except OSError:
                pass
    return dest_path


def restore_database(backup_path: Path | str, db_path: Path | str,
                     pre_restore_dir: Path | str | None = None) -> Path | None:
    """Restore a backup after verifying its integrity. Returns pre-restore backup path."""
    backup = Path(backup_path)
    target = Path(db_path)
    if not backup.is_file():
        raise FileNotFoundError(f"Backup not found: {backup}")
    check = database_integrity(backup)
    if not check["ok"]:
        raise ValueError(f"Backup failed integrity check: {check['integrity']} {check['foreign_key_errors']}")
    pre_backup = None
    if target.exists():
        pre_backup = backup_database(target, backup_dir=pre_restore_dir or target.parent / "backups")
    src = sqlite3.connect(str(backup))
    dst = sqlite3.connect(str(target), timeout=20)
    try:
        src.backup(dst)
        dst.commit()
    finally:
        dst.close()
        src.close()
    return pre_backup
