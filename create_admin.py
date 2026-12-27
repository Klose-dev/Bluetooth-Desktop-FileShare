"""Create or reset a local account in the SQLite database.

Usage:
    python create_admin.py --email admin@fileshare.local --name "Alex Rivera" --password "Admin123!"
    python create_admin.py --reset-demo      # restore the seeded demo dataset

Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes; nothing is sent over the network.
"""
from __future__ import annotations

import argparse
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Create or update a Bluetooth Desktop FileShare account.")
    parser.add_argument("--email", help="Account email address")
    parser.add_argument("--name", help="Full display name")
    parser.add_argument("--username", help="Username (defaults to the email local part)")
    parser.add_argument("--password", help="Password (at least 8 characters)")
    parser.add_argument("--role", choices=["Administrator", "Regular User"], default="Regular User")
    parser.add_argument("--title", choices=["", "Primary Administrator"], default="",
                        help="Administrator title; only one active Primary Administrator is allowed")
    parser.add_argument("--status", choices=["Active", "Pending", "Suspended"], default="Active")
    parser.add_argument("--reset-demo", action="store_true",
                        help="Wipe the local database and re-seed the default accounts and sample workspace data")
    args = parser.parse_args()

    from fileshare import services
    from fileshare.db import DB, get_db, now_str, set_db

    if args.reset_demo:
        from fileshare.config import DB_PATH
        for suffix in ("", "-wal", "-shm"):
            p = DB_PATH.with_name(DB_PATH.name + suffix)
            if p.exists():
                try:
                    p.unlink()
                except OSError as exc:
                    print(f"Could not remove {p}: {exc}")
                    return 1
        set_db(DB(DB_PATH))
        db = get_db()
        db.init(seed=True)
        print(f"Database reset and re-seeded at {DB_PATH}")
        print("Default accounts:")
        print("  admin@fileshare.local / Admin123!        (Primary Administrator)")
        print("  john.doe@fileshare.local / User1234!     (Regular User)")
        return 0

    if not (args.email and args.name and args.password):
        parser.error("--email, --name and --password are required (or use --reset-demo)")
    if len(args.password) < 8:
        parser.error("Password must be at least 8 characters")

    db = get_db()
    db.init(seed=True)
    if args.role == "Administrator":
        args.title = "Primary Administrator"
        existing_primary = db.one("SELECT id FROM users WHERE role='Administrator' AND status='Active' "
                                  "AND admin_title='Primary Administrator'")
        existing_target = db.one("SELECT id FROM users WHERE lower(email)=? OR lower(username)=?", 
                                 (args.email.strip().lower(), (args.username or args.email.split("@")[0]).strip().lower()))
        if existing_primary and (not existing_target or existing_primary["id"] != existing_target["id"]):
            parser.error("An active Primary Administrator already exists. Demote or deactivate that account first.")
    email = args.email.strip().lower()
    username = (args.username or email.split("@")[0]).strip().lower()
    salt, digest = services.hash_password(args.password)
    existing = db.one("SELECT * FROM users WHERE lower(email)=? OR lower(username)=?", (email, username))
    if existing:
        db.execute(
            "UPDATE users SET name=?, email=?, password_hash=?, salt=?, role=?, admin_title=?, status=?, "
            "failed_attempts=0, locked_until='', lockout_count=0, last_login_at='', updated_at=? WHERE id=?",
            (args.name.strip(), email, digest, salt, args.role, args.title, args.status,
             now_str(), existing["id"]),
        )
        services.audit("Administrator CLI", "Account updated",
                       f"{args.name.strip()} ({email}) updated via create_admin.py", "Governance", "Info")
        print(f"Updated account {email} ({args.role}, {args.status}).")
    else:
        uid = db.execute(
            "INSERT INTO users(name,username,email,password_hash,salt,role,admin_title,status,computer_name,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (args.name.strip(), username, email, digest, salt, args.role, args.title, args.status,
             "", now_str()),
        )
        services.audit("Administrator CLI", "Account created",
                       f"{args.name.strip()} ({email}) created via create_admin.py", "Governance", "Info")
        print(f"Created account {email} ({args.role}, {args.status}) with user id {uid}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
