"""User dashboard and administrator dashboard."""
from __future__ import annotations

import html
import re

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget,
)

from .. import security, services, theme, widgets
from ..db import get_db, now_str, parse_time
from ..widgets import (Avatar, Banner, Card, Pill, ScrollablePage, StatTile, empty_state,
                       page_header, status_tone)


def _device_icon_tile(dark: bool = False) -> QLabel:
    tile = QLabel()
    tile.setFixedSize(38, 38)
    tile.setAlignment(Qt.AlignCenter)
    tile.setPixmap(theme.icon_pixmap("laptop", theme.BLUE, 19))
    tile.setStyleSheet("background: #EAF4FF; border-radius: 9px;")
    return tile


def _activity_icon_tile(icon_name: str, bg: str = "#EAF4FF", color: str = theme.BLUE) -> QLabel:
    tile = QLabel()
    tile.setFixedSize(30, 30)
    tile.setAlignment(Qt.AlignCenter)
    tile.setPixmap(theme.icon_pixmap(icon_name, color, 16))
    tile.setStyleSheet(f"background: {bg}; border-radius: 8px;")
    return tile


def _device_row(dev: dict) -> QWidget:
    row = QFrame()
    row.setObjectName("listRow")
    lay = QHBoxLayout(row)
    lay.setContentsMargins(12, 10, 12, 10)
    lay.setSpacing(11)
    lay.addWidget(_device_icon_tile())
    col = QVBoxLayout()
    col.setSpacing(2)
    name = QLabel(dev["name"])
    name.setObjectName("rowTitle")
    col.addWidget(name)
    owner = QLabel(f"User: {dev.get('owner_name') or '—'}")
    owner.setObjectName("muted")
    col.addWidget(owner)
    lay.addLayout(col, 1)
    pills = QVBoxLayout()
    pills.setSpacing(4)
    connected = bool(dev.get("online"))
    p1 = Pill("Connected" if connected else "Offline", "success" if connected else "neutral",
              "check_circle" if connected else "schedule")
    p2 = Pill("Trusted Device" if dev.get("trusted") else "Not Yet Trusted",
              "info" if dev.get("trusted") else "warning",
              "verified_user" if dev.get("trusted") else "warning")
    pills.addWidget(p1, 0, Qt.AlignRight)
    pills.addWidget(p2, 0, Qt.AlignRight)
    lay.addLayout(pills)
    return row


def _activity_row(icon_name: str, title_html: str, subtitle: str, when: str,
                  bg: str = "#EAF4FF", color: str = theme.BLUE) -> QWidget:
    row = QFrame()
    row.setObjectName("listRow")
    lay = QHBoxLayout(row)
    lay.setContentsMargins(12, 9, 12, 9)
    lay.setSpacing(10)
    lay.addWidget(_activity_icon_tile(icon_name, bg, color), 0, Qt.AlignTop)
    col = QVBoxLayout()
    col.setSpacing(2)
    main = QLabel(title_html)
    main.setTextFormat(Qt.RichText)
    main.setWordWrap(True)
    main.setStyleSheet("font-size: 12px; color: #1B2B40;")
    col.addWidget(main)
    sub = QLabel(subtitle)
    sub.setObjectName("muted")
    sub.setWordWrap(True)
    col.addWidget(sub)
    lay.addLayout(col, 1)
    t = QLabel(services.time_ago(when))
    t.setObjectName("mutedSmall")
    t.setAlignment(Qt.AlignTop | Qt.AlignRight)
    lay.addWidget(t)
    return row


class DashboardPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        user = shell.user
        db = get_db()
        uid = user["id"]

        devices = db.query("SELECT * FROM devices ORDER BY trusted DESC, online DESC, id ASC")
        trusted = [d for d in devices if d.get("trusted")]
        connected = [d for d in trusted if d.get("online")]
        sent = db.query("SELECT * FROM transfers WHERE user_id=? AND direction='Outgoing'", (uid,))
        received = db.query("SELECT * FROM transfers WHERE user_id=? AND direction='Incoming'", (uid,))
        sent_done = [t for t in sent if t["status"] == "Completed"]
        recv_done = [t for t in received if t["status"] == "Completed"]
        msgs = db.query("SELECT * FROM messages WHERE user_id=?", (uid,))
        unread = sum(1 for m in msgs if m["direction"] == "in" and m["read"] == 0)

        device_pill = QFrame()
        dp = QHBoxLayout(device_pill)
        dp.setContentsMargins(0, 0, 0, 0)
        dp.setSpacing(6)
        dp.addWidget(theme.icon_label("laptop", theme.BLUE, 16))
        comp = QLabel(services.local_device_name())
        comp.setStyleSheet("font-weight: 600; font-size: 12px; color: #1B2B40;")
        dp.addWidget(comp)

        bt_ok = shell.bt.available
        subtitle = ("Your computer is connected and ready to share files over Bluetooth."
                    if bt_ok else
                    "Your workspace is ready. Bluetooth transport is currently unavailable — see Devices for details.")
        self.body.addWidget(page_header(f"Welcome, {user['name'].split()[0]}!", subtitle, [device_pill]))

        metrics = QHBoxLayout()
        metrics.setSpacing(14)
        week_start = parse_time(now_str()) - __import__("datetime").timedelta(days=7)
        sent_week = sum(t["size_bytes"] for t in sent_done if parse_time(t["created_at"]) >= week_start)
        tiles = [
            StatTile("Connected Devices", len(connected),
                     f"{len(trusted)} trusted, {len([d for d in devices if not d['trusted']])} unverified", "devices"),
            StatTile("Files Sent", len(sent_done),
                     f"{services.fmt_size(sent_week)} this week" if sent_week else "Completed outgoing transfers", "upload"),
            StatTile("Files Received", len(recv_done), "Saved to Downloads", "download"),
            StatTile("Messages", len(msgs), f"{unread} unread message{'s' if unread != 1 else ''}", "chat"),
        ]
        for tile in tiles:
            metrics.addWidget(tile, 1)
        self.body.addLayout(metrics)

        columns = QHBoxLayout()
        columns.setSpacing(16)
        left = QVBoxLayout()
        left.setSpacing(16)
        right = QVBoxLayout()
        right.setSpacing(16)

        # Connected devices
        manage = widgets.link_button("Manage Devices", lambda: shell.navigate("devices"))
        dev_card = Card("Connected Devices",
                        "Connected computers are nearby now. Trusted devices are approved for safe sharing.",
                        right_widget=manage)
        if trusted:
            for dev in trusted[:4]:
                dev_card.add(_device_row(dev))
        else:
            dev_card.add(empty_state("devices", "No trusted devices yet",
                                     "Add a paired computer in Devices and ask an administrator to admit it."))
        left.addWidget(dev_card)

        # Recent activity
        items: list[tuple[str, QWidget]] = []
        for m in sorted(msgs, key=lambda x: x["created_at"], reverse=True)[:4]:
            preview = (m["body"][:70] + "…") if len(m["body"]) > 70 else m["body"]
            if m["direction"] == "in":
                title = f"New message from <b>{html.escape(m['peer_name'])}</b>"
            else:
                title = f"Sent message to <b>{html.escape(m['peer_name'])}</b>"
            sub = f"“{html.escape(preview)}”" + ("" if m["status"] != "Queued" else " · Queued for delivery")
            items.append((m["created_at"], _activity_row(
                "chat", title, sub, m["created_at"], "#EAF4FF", theme.BLUE)))
        for t in sorted(received + sent, key=lambda x: x["created_at"], reverse=True)[:6]:
            if t["direction"] == "Incoming":
                title = f"Received <b>{html.escape(t['filename'])}</b> ({services.fmt_size(t['size_bytes'])}) from {html.escape(t['peer_name'])}"
                if t["status"] == "Completed":
                    sub = "Transfer completed · Defender inspection finished"
                    icon, bg, col = "download_done", "#E4F7EA", theme.GREEN
                else:
                    sub = t["error"] or t["status"]
                    icon, bg, col = "warning", "#FFF4DB", theme.AMBER
            else:
                title = f"Sent <b>{html.escape(t['filename'])}</b> ({services.fmt_size(t['size_bytes'])}) to {html.escape(t['peer_name'])}"
                if t["status"] == "Completed":
                    sub = "Delivered via Bluetooth"
                    icon, bg, col = "upload", "#EAF4FF", theme.BLUE
                else:
                    sub = t["error"] or t["status"]
                    icon, bg, col = "swap", "#FFF4DB", theme.AMBER
            items.append((t["created_at"], _activity_row(icon, title, sub, t["created_at"], bg, col)))
        for dev in connected[:3]:
            items.append((dev.get("last_seen") or now_str(),
                          _activity_row("bluetooth", f"Trusted link with <b>{html.escape(dev['name'])}</b>",
                                        "Trusted Bluetooth device available for file transfer",
                                        dev.get("last_seen") or now_str(), "#E4F7EA", theme.GREEN)))
        items.sort(key=lambda x: x[0], reverse=True)
        activity_card = Card("Recent Activity",
                             "Newest transfers, private messages and trusted device activity.",
                             right_widget=widgets.link_button("View All", lambda: shell.navigate("transfers")))
        if items:
            for _, widget in items[:6]:
                activity_card.add(widget)
        else:
            activity_card.add(empty_state("history", "No activity yet",
                                          "Send a file or start a conversation to see activity here."))
        left.addWidget(activity_card)
        left.addStretch()

        # Quick actions
        qa = Card("Quick Actions", "Start a common task with one click.")
        grid = QGridLayout()
        grid.setSpacing(9)
        actions = [
            ("Send Files", "upload", "files", "primary"),
            ("Open Chat", "chat", "messages", "softPrimary"),
            ("View Transfers", "swap", "transfers", "softPrimary"),
            ("Settings", "settings", "settings", "softPrimary"),
        ]
        for i, (label, ic, route, kind) in enumerate(actions):
            btn = widgets.make_button(label, ic, kind, on_click=lambda _=False, r=route: shell.navigate(r),
                                      icon_color="#FFFFFF" if kind == "primary" else theme.BLUE)
            btn.setMinimumHeight(38)
            grid.addWidget(btn, i // 2, i % 2)
        qa.add_layout(grid)
        right.addWidget(qa)

        # Security status
        defender = security.defender_status()
        latest = db.one("SELECT * FROM inspections WHERE user_id=? ORDER BY id DESC LIMIT 1", (uid,))
        sec_card = Card(right_widget=Pill("Monitored" if defender["available"] else "Unverified",
                                          "success" if defender["available"] else "warning",
                                          "shield_check" if defender["available"] else "schedule"))
        sec_head = QHBoxLayout()
        sec_head.setSpacing(8)
        sec_head.addWidget(theme.icon_label("shield", theme.BLUE, 18))
        st = QLabel("Security Status")
        st.setObjectName("cardTitle")
        sec_head.addWidget(st)
        sec_head.addStretch()
        sec_card.outer.insertLayout(0, sec_head)

        defender_box = QFrame()
        defender_box.setObjectName("subCard")
        dl = QVBoxLayout(defender_box)
        dl.setContentsMargins(12, 10, 12, 10)
        dl.setSpacing(3)
        top = QHBoxLayout()
        t = QLabel("Windows Defender")
        t.setStyleSheet("font-weight: 600; font-size: 12px;")
        top.addWidget(t, 1)
        top.addWidget(Pill("Available" if defender["available"] and defender["realtime"] else
                           ("Available" if defender["available"] else "Unavailable"),
                           "success" if defender["available"] else "warning",
                           "check_circle" if defender["available"] else "warning"))
        dl.addLayout(top)
        dnote = QLabel("Protection service detected on this PC" if defender["available"] else defender["reason"])
        dnote.setObjectName("muted")
        dnote.setWordWrap(True)
        dl.addWidget(dnote)
        sec_card.add(defender_box)

        latest_box = QFrame()
        latest_box.setObjectName("subCard")
        ll = QVBoxLayout(latest_box)
        ll.setContentsMargins(12, 10, 12, 10)
        ll.setSpacing(3)
        top = QHBoxLayout()
        t = QLabel("Latest File Inspection")
        t.setStyleSheet("font-weight: 600; font-size: 12px;")
        top.addWidget(t, 1)
        if latest:
            res = latest["result"]
            tone = "success" if "No Threats" in res else ("danger" if "Threat" in res else "warning")
            short = "Clean" if "No Threats" in res else ("Quarantined" if "Quarantine" in res else "Unverified")
            top.addWidget(Pill(short, tone, "check_circle" if tone == "success" else "warning"))
        else:
            top.addWidget(Pill("Unverified", "warning", "schedule"))
        ll.addLayout(top)
        if latest:
            lnote = QLabel(f"{latest['filename']} · {services.fmt_short_time(latest['inspected_at'])}")
        else:
            lnote = QLabel("Security status has not been checked yet")
        lnote.setObjectName("muted")
        lnote.setWordWrap(True)
        ll.addWidget(lnote)
        sec_card.add(latest_box)

        sec_card.add_text("Always review files from untrusted devices before opening them. "
                          "SHA-256 checks integrity; Microsoft Defender inspects for malware.")
        open_sec = widgets.make_button("Open Security Centre", "security", "secondary",
                                       on_click=lambda: shell.navigate("security"), icon_color=theme.BLUE)
        sec_card.add(open_sec)
        right.addWidget(sec_card)
        right.addStretch()

        columns.addLayout(left, 2)
        columns.addLayout(right, 1)
        self.body.addLayout(columns)
        self.body.addStretch()


class AdminDashboardPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        db = get_db()
        user = shell.user

        header = page_header(
            "Administrator Dashboard",
            "Central governance for users, trusted devices, Primary Administrator approvals, Safe Mode, and security monitoring.",
        )
        self.body.addWidget(header)

        admins = db.query("SELECT * FROM users WHERE role='Administrator' AND status='Active' ORDER BY id")
        if len(admins) >= 2:
            governance_text = f"Primary Administrator Governance ({admins[0]['name']})"
        else:
            governance_text = "Primary Administrator Governance"
        gov = QFrame()
        gov.setObjectName("banner")
        gov.setProperty("tone", "info")
        gl = QHBoxLayout(gov)
        gl.setContentsMargins(14, 11, 14, 11)
        gl.setSpacing(10)
        gl.addWidget(theme.icon_label("verified_user", theme.BLUE, 20), 0, Qt.AlignTop)
        gcol = QVBoxLayout()
        gcol.setSpacing(2)
        gt = QLabel(governance_text)
        gt.setObjectName("bannerHeading")
        gcol.addWidget(gt)
        gd = QLabel("Sensitive actions require approval from the Primary Administrator. "
                    "All decisions are cryptographically signed and written to the audit log.")
        gd.setObjectName("bannerText")
        gd.setWordWrap(True)
        gcol.addWidget(gd)
        gl.addLayout(gcol, 1)
        self.body.addWidget(gov)

        users = db.query("SELECT * FROM users")
        total_users = len(users)
        active_users = sum(1 for u in users if u["status"] == "Active")
        admins_n = sum(1 for u in users if u["role"] == "Administrator" and u["status"] == "Active")
        pending_users = sum(1 for u in users if u["status"] == "Pending")
        devices = db.query("SELECT * FROM devices")
        trusted_devices = sum(1 for d in devices if d["authorized"] and d["trusted"])
        connected_devices = sum(1 for d in devices if d["online"] and d["authorized"])
        pending_approvals = services.pending_approval_count()
        active_transfers = int(db.scalar(
            "SELECT COUNT(*) FROM transfers WHERE status IN ('Waiting for Acceptance','Connecting','Transferring','Paused')",
            (), 0))
        quarantined = int(db.scalar("SELECT COUNT(*) FROM quarantine", (), 0))
        unverified = int(db.scalar(
            "SELECT COUNT(*) FROM inspections WHERE result LIKE 'Unverified%'", (), 0))
        alerts = quarantined + unverified

        grid = QGridLayout()
        grid.setSpacing(14)
        stats = [
            ("Total Registered Users", total_users, f"{total_users - admins_n} Regular · {admins_n} Admins", "group"),
            ("Active Users", active_users, "Approved & enabled", "verified_user"),
            ("Pending Registrations", pending_users, "Awaiting admin approval", "schedule"),
            ("Trusted Devices", trusted_devices, "Authorized computers", "devices"),
            ("Currently Connected Devices", connected_devices, "Online Bluetooth devices", "bluetooth"),
            ("Pending Administrator Approvals", pending_approvals, "Administrator review queue", "gavel"),
            ("Active File Transfers", active_transfers, "Across authorized peers", "swap"),
            ("Security Alerts", alerts, f"{quarantined} Quarantined · {unverified} Unverified", "shield"),
        ]
        for i, (title, value, note, ic) in enumerate(stats):
            grid.addWidget(StatTile(title, value, note, ic), i // 4, i % 4)
        for c in range(4):
            grid.setColumnStretch(c, 1)
        self.body.addLayout(grid)

        cols = QHBoxLayout()
        cols.setSpacing(16)
        left = QVBoxLayout()
        left.setSpacing(16)
        right = QVBoxLayout()
        right.setSpacing(16)

        # Approval overview
        appr_card = Card(
            "Administrator Approval Overview",
            "Outstanding approval requests. No action is marked Approved until the Primary Administrator verifies it.",
            right_widget=widgets.link_button("View All Requests →", lambda: shell.navigate("approvals")),
        )
        rows = db.query(
            "SELECT * FROM approvals WHERE status IN ('Pending First Approval') "
            "ORDER BY id DESC LIMIT 5")
        table = widgets.make_table(["Request ID", "Request Type", "Requesting Person", "Date Submitted", "Status"],
                                   column_widths={0: 108, 1: 150, 2: 112, 3: 100, 4: 185},
                                   stretch_col=1, row_height=42)
        table.setRowCount(len(rows))
        for i, a in enumerate(rows):
            widgets.table_cell(table, i, 0, services.approval_code(a["id"], a["created_at"]), color=theme.BLUE, bold=True)
            widgets.table_cell(table, i, 1, a["request_type"])
            widgets.table_cell(table, i, 2, a["requester"])
            widgets.table_cell(table, i, 3, services.fmt_short_time(a["created_at"]))
            widgets.table_pill(table, i, 4, a["status"])
        table.setMinimumHeight(230)
        table.cellClicked.connect(lambda r, c: shell.navigate("approvals"))
        appr_card.add(table)
        left.addWidget(appr_card)

        # Recent admin activity
        logs = db.query(
            "SELECT * FROM audit_logs WHERE category <> 'Messaging' ORDER BY id DESC LIMIT 6")
        act_card = Card("Recent Administrative Activity", "Private messages are excluded from all audit records.",
                        right_widget=widgets.link_button("Open Audit Logs", lambda: shell.navigate("audit")))
        if logs:
            for log in logs:
                act_card.add(_activity_row(
                    "history", f"<b>{html.escape(log['action'])}</b>",
                    log["detail"] or log["actor"], log["created_at"]))
        else:
            act_card.add(empty_state("history", "No recorded activity"))
        left.addWidget(act_card)
        left.addStretch()

        # Network overview
        net_card = Card("Network Overview", right_widget=widgets.link_button("Manage Devices", lambda: shell.navigate("devices")))
        online = sum(1 for d in devices if d["online"])
        offline = len(devices) - online
        untrusted = sum(1 for d in devices if not d["trusted"])
        net_card.add(widgets.info_row("Network Status", "Operational" if shell.bt.available else "Local only — Bluetooth unavailable",
                                      theme.GREEN if shell.bt.available else theme.AMBER))
        net_card.add(widgets.info_row("Online / Offline", f"{online} Online · {offline} Offline"))
        net_card.add(widgets.info_row("Trusted / Untrusted", f"{trusted_devices} Trusted · {untrusted} Untrusted"))
        right.addWidget(net_card)

        # Safe Mode overview
        safe = services.safe_mode_active()
        safe_card = Card("Safe Mode Overview")
        safe_card.add(widgets.info_row("Current State", "Active" if safe else "Inactive", theme.AMBER if safe else theme.GREEN))
        safe_card.add(widgets.info_row("Admission Policy", "Relaxed for compatible peers" if safe else "Strict (Approved Only)"))
        pending_safe = db.one(
            "SELECT * FROM approvals WHERE request_type IN ('Safe Mode Activation','Safe Mode Deactivation') "
            "AND status IN ('Pending First Approval') ORDER BY id DESC LIMIT 1")
        safe_card.add(widgets.info_row(
            "Pending Request",
            f"{services.approval_code(pending_safe['id'], pending_safe['created_at'])} · {pending_safe['status']}" if pending_safe else "None"))
        safe_card.add_text("Safe Mode relaxes per-device admission requirements for compatible peers, but never disables "
                           "authentication, encryption, malware inspection, or integrity verification.")
        safe_card.add(widgets.make_button("Manage Safe Mode", "safety", "secondary",
                                          on_click=lambda: shell.navigate("safe_mode"), icon_color=theme.BLUE))
        right.addWidget(safe_card)

        # Security overview
        defender = security.defender_status()
        latest = db.one("SELECT * FROM inspections ORDER BY id DESC LIMIT 1")
        sec_card = Card("Security Overview", right_widget=widgets.link_button("Open Security Centre", lambda: shell.navigate("security")))
        sec_card.add(widgets.info_row("Microsoft Defender",
                                      "Available · Real-Time On" if defender["available"] and defender["realtime"] else
                                      ("Available" if defender["available"] else "Unavailable"),
                                      theme.GREEN if defender["available"] else theme.AMBER))
        if latest:
            res = latest["result"]
            sec_card.add(widgets.info_row("Latest File Inspection", res,
                                          theme.GREEN if "No Threats" in res else (theme.RED if "Threat" in res else theme.AMBER)))
        else:
            sec_card.add(widgets.info_row("Latest File Inspection", "No inspections recorded"))
        sec_card.add(widgets.info_row("Quarantined Files", f"{quarantined} Blocked", theme.RED if quarantined else theme.GREEN))
        sec_card.add(widgets.info_row("Unverified Inspections", f"{unverified} Unverified", theme.AMBER if unverified else theme.GREEN))
        right.addWidget(sec_card)
        right.addStretch()

        cols.addLayout(left, 2)
        cols.addLayout(right, 1)
        self.body.addLayout(cols)
        self.body.addStretch()
