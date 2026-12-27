"""Application-wide constants, paths and runtime configuration."""
from __future__ import annotations

import os
import socket
from pathlib import Path

APP_NAME = "Bluetooth Desktop FileShare"
APP_VERSION = "3.0.0"

APP_DIR = Path(os.environ.get("FILESHARE_APP_DIR", str(Path.home() / ".bluetooth_desktop_fileshare")))
APP_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = Path(os.environ.get("FILESHARE_DB_PATH", str(APP_DIR / "fileshare.db")))
STAGING_DIR = Path(os.environ.get("FILESHARE_STAGING_DIR", str(APP_DIR / "staging")))
STAGING_DIR.mkdir(parents=True, exist_ok=True)
QUARANTINE_DIR = APP_DIR / "quarantine"
QUARANTINE_DIR.mkdir(exist_ok=True)
KEYS_DIR = APP_DIR / "keys"
KEYS_DIR.mkdir(exist_ok=True)
BACKUP_DIR = APP_DIR / "backups"
BACKUP_DIR.mkdir(exist_ok=True)
CONFIG_FILE = APP_DIR / "config.json"

DEFAULT_DOWNLOAD_DIR = Path.home() / "Downloads"

# RFCOMM service channel used by FileShare peers. Both computers run this app.
RFCOMM_CHANNEL = 15
RFCOMM_LISTEN_ADDRESS = "00:00:00:00:00:00"
TCP_TEST_PORT = int(os.environ.get("FILESHARE_TCP_PORT", "47615"))

APP_TITLE = "Bluetooth Desktop FileShare"
ADMIN_EMAIL = "admin@fileshare.local"
ADMIN_PASSWORD = "Admin123!"
DEMO_USER_EMAIL = "john.doe@fileshare.local"
DEMO_USER_PASSWORD = "User1234!"

PROTOCOL_VERSION = 3
SUPPORTED_PROTOCOL_VERSIONS = (3,)


def transport_mode() -> str:
    """'tcp' is only used by automated tests and local development."""
    return "tcp" if os.environ.get("FILESHARE_TEST_TRANSPORT", "").lower() == "tcp" else "rfcomm"


def computer_name() -> str:
    try:
        return socket.gethostname().upper()
    except Exception:
        return "WINDOWS-PC"


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except Exception:
        return default
