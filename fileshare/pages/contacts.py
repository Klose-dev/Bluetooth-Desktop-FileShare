"""Contacts & Devices (regular users) and Network & Devices (administrators)."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog, QFrame, QHBoxLayout, QInputDialog, QLabel, QMessageBox,
    QVBoxLayout, QWidget,
)

from .. import services, theme, widgets
from ..db import get_db, now_str
from ..widgets import Avatar, Banner, Card, Pill, ScrollablePage, empty_state, page_header


class DeviceDetailDialog(QDialog):
    def __init__(self, shell, device_id: int, parent=None):
        super().__init__(parent or shell)
        self.shell = shell
        self.device_id = device_id
        self.setWindowTitle("Device Details")
        self.setMinimumWidth(520)
        self.outer = QVBoxLayout(self)
        self.outer.setContentsMargins(22, 20, 22, 18)
        self.outer.setSpacing(12)
        self._build()

    def _build(self):
        widgets.clear_layout(self.outer)
        dev = get_db().one("SELECT * FROM devices WHERE id=?", (self.device_id,))
        if not dev:
            self.outer.addWidget(QLabel("Device not found."))
            return
        head = QHBoxLayout()
        head.addWidget(Avatar(dev.get("owner_name") or dev["name"], 42))
        col = QVBoxLayout()
        col.setSpacing(1)
        nm = QLabel(dev["name"])
        nm.setObjectName("dialogTitle")
        col.addWidget(nm)
        ow = QLabel(f"{dev.get('owner_name') or '—'} · {dev.get('role') or 'Regular User'}")
        ow.setObjectName("muted")
        col.addWidget(ow)
        head.addLayout(col, 1)
        head.addWidget(Pill("Trusted" if dev.get("trusted") else "Untrusted",
                            "success" if dev.get("trusted") else "warning",
                            "verified_user" if dev.get("trusted") else "warning"), 0, Qt.AlignTop)
        head.addWidget(Pill("Connected" if dev.get("online") else "Disconnected",
                            "success" if dev.get("online") else "neutral"), 0, Qt.AlignTop)
        self.outer.addLayout(head)
        self.outer.addWidget(widgets.divider())
        box = QFrame()
        box.setObjectName("subCard")
        bl = QVBoxLayout(box)
        bl.setContentsMargins(14, 12, 14, 12)
        bl.setSpacing(3)
        bl.addWidget(widgets.info_row("Device Identity", dev.get("device_id") or "—"))
        bl.addWidget(widgets.info_row("Bluetooth Address", dev.get("address") or "Not recorded"))
        bl.addWidget(widgets.info_row("Network Authorization",
                                      "Authorized Network Member" if dev.get("authorized") else "Not Authorized"))
        bl.addWidget(widgets.info_row("Bluetooth Availability",
                                      "Discoverable Nearby" if dev.get("online") else "Not Currently Reachable"))
        bl.addWidget(widgets.info_row("Last Connected",
                                      services.fmt_datetime(dev.get("last_seen")) if dev.get("last_seen") else "Never"))
        bl.addWidget(widgets.info_row("Recorded", services.fmt_datetime(dev.get("created_at"))))
        if dev.get("notes"):
            bl.addWidget(widgets.info_row("Notes", dev["notes"]))
        self.outer.addWidget(box)

        hint = QLabel("A nearby Bluetooth computer is not automatically trusted. Only administrator-approved "
                      "computers can exchange files and messages."
                      if not dev.get("trusted") else
                      "This device is both trusted and authorized for direct Bluetooth transfers.")
        hint.setObjectName("muted")
        hint.setWordWrap(True)
        self.outer.addWidget(hint)

        btns = QHBoxLayout()
        if dev.get("address"):
            ping = widgets.make_button("Check Availability", "bluetooth", "secondary",
                                       on_click=self._ping, icon_color=theme.BLUE)
            btns.addWidget(ping)
        btns.addStretch()
        btns.addWidget(widgets.make_button("Close", None, "primary", on_click=self.accept))
        self.outer.addLayout(btns)

    def _ping(self):
        dev = get_db().one("SELECT * FROM devices WHERE id=?", (self.device_id,))
        if not dev:
            return
        if not self.shell.bt.available and self.shell.bt.mode != "tcp":
            QMessageBox.warning(self, "Bluetooth unavailable",
                                self.shell.bt.availability_reason or "The Bluetooth transport is not available.")
            return
        self.shell.bt.ping_device(self.device_id)
        QMessageBox.information(self, "Availability Check",
                                f"Checking whether {dev['name']} is reachable over Bluetooth. "
                                "The device status updates when the check finishes.")


def _device_card(shell, dev: dict, admin: bool = False) -> QFrame:
    card = QFrame()
    card.setObjectName("card")
    lay = QVBoxLayout(card)
    lay.setContentsMargins(16, 13, 16, 12)
    lay.setSpacing(9)
    top = QHBoxLayout()
    top.setSpacing(11)
    icon = QLabel()
    icon.setFixedSize(38, 38)
    icon.setAlignment(Qt.AlignCenter)
    icon.setPixmap(theme.icon_pixmap("admin" if (dev.get("role") == "Administrator") else "laptop",
                                     theme.BLUE if dev.get("authorized") else theme.MUTED, 19))
    icon.setStyleSheet("background: #EAF4FF; border-radius: 10px;")
    top.addWidget(icon, 0, Qt.AlignTop)
    col = QVBoxLayout()
    col.setSpacing(1)
    nm = QLabel(dev["name"])
    nm.setStyleSheet("font-size: 14px; font-weight: 700;")
    col.addWidget(nm)
    role = QLabel(f"{(dev.get('role') or 'Regular User')} · Owner: {dev.get('owner_name') or '—'}")
    role.setObjectName("muted")
    col.addWidget(role)
    owner_note = ("Authorized Network Member" if dev.get("authorized")
                  else "Nearby Bluetooth Signal Only (Pending Admin Approval)")
    own = QLabel(owner_note + f" · {dev.get('address') or 'no address'}")
    own.setObjectName("mutedSmall")
    own.setWordWrap(True)
    col.addWidget(own)
    top.addLayout(col, 1)
    pills = QVBoxLayout()
    pills.setSpacing(4)
    pills.addWidget(Pill("Trusted" if dev.get("trusted") else "Untrusted",
                         "success" if dev.get("trusted") else "warning",
                         "verified_user" if dev.get("trusted") else "warning"), 0, Qt.AlignRight)
    pills.addWidget(Pill("Connected" if dev.get("online") else "Offline",
                         "success" if dev.get("online") else "neutral",
                         "check_circle" if dev.get("online") else "schedule"), 0, Qt.AlignRight)
    top.addLayout(pills)
    lay.addLayout(top)
    if dev.get("notes"):
        note = QLabel(dev["notes"])
        note.setObjectName("muted")
        note.setWordWrap(True)
        lay.addWidget(note)
    actions = QHBoxLayout()
    actions.setSpacing(8)
    if dev.get("trusted") and dev.get("authorized"):
        ping_btn = widgets.make_button("Check Availability", "bluetooth", "softPrimary",
                                       on_click=lambda _=False, did=dev["id"]: _ping(shell, did),
                                       icon_color=theme.BLUE)
        actions.addWidget(ping_btn)
        chat_btn = widgets.make_button("Open Chat", "chat", "secondary",
                                       on_click=lambda _=False, did=dev["id"]: _open_chat(shell, did),
                                       icon_color=theme.BLUE)
        actions.addWidget(chat_btn)
    actions.addWidget(widgets.make_button("View Device Details", "description", "secondary",
                                          on_click=lambda _=False, did=dev["id"]: _detail(shell, did),
                                          icon_color=theme.BLUE))
    actions.addStretch()
    if admin:
        if dev.get("trusted") and dev.get("authorized"):
            actions.addWidget(widgets.make_button("Request Revocation", "block", "dangerButton",
                                                  on_click=lambda _=False, did=dev["id"]: _request_revocation(shell, did)))
        else:
            actions.addWidget(widgets.make_button("Request Admission", "verified_user", "primary",
                                                  on_click=lambda _=False, did=dev["id"]: _request_admission(shell, did),
                                                  icon_color="#FFFFFF"))
    lay.addLayout(actions)
    return card


def _ping(shell, did: int):
    dev = get_db().one("SELECT * FROM devices WHERE id=?", (did,))
    if not dev:
        return
    if not shell.bt.available and shell.bt.mode != "tcp":
        QMessageBox.warning(shell, "Bluetooth unavailable",
                            shell.bt.availability_reason or "The Bluetooth transport is not available.")
        return
    shell.bt.ping_device(did)
    page = (shell.pages.get("contacts") or shell.pages.get("devices")
            or shell.pages.get("devices_admin"))
    if page is not None and hasattr(page, "set_status"):
        page.set_status(f"Checking availability of {dev['name']} over Bluetooth…", "info")


def _open_chat(shell, did: int):
    shell.navigate("messages")
    page = shell.pages.get("messages")
    if page is not None:
        page._select_peer(did)


def _detail(shell, did: int):
    dlg = DeviceDetailDialog(shell, did, shell)
    dlg.exec()
    shell.refresh_current()


def _request_admission(shell, did: int) -> None:
    db = get_db()
    dev = db.one("SELECT * FROM devices WHERE id=?", (did,))
    if not dev:
        return
    admin = shell.user
    existing = db.one(
        "SELECT * FROM approvals WHERE request_type='New Device Admission' AND status IN "
        "('Pending First Approval') AND payload LIKE ?",
        (f'%"device_id": {did}%',),
    )
    if existing:
        QMessageBox.information(shell, "Already Pending",
                                f"An admission request for {dev['name']} is already awaiting approval "
                                f"({services.approval_code(existing['id'], existing['created_at'])}).")
        return
    if dev.get("user_id"):
        user = db.one("SELECT * FROM users WHERE id=?", (dev["user_id"],))
        reg_pending = db.one(
            "SELECT * FROM approvals WHERE request_type='New User Registration' AND status IN "
            "('Pending First Approval') AND payload LIKE ?",
            (f'%"user_id": {dev["user_id"]}%',),
        )
        if reg_pending:
            QMessageBox.information(
                shell, "Registration pending",
                f"{user['name'] if user else 'This user'} still has a pending registration request "
                f"({services.approval_code(reg_pending['id'], reg_pending['created_at'])}). "
                "Approving that registration activates the account and its workstation.",
            )
            return
    from ..auth import require_reauth
    token = require_reauth(shell, shell, f"requesting admission of {dev['name']}")
    if not token:
        return
    try:
        aid = services.create_approval(
            "New Device Admission", admin["name"], admin["id"], dev["name"],
            f"Admit {dev['name']} ({dev.get('address') or 'no address'}) as an authorized network device"
            + (f" for {dev.get('owner_name')}." if dev.get("owner_name") else "."),
            payload={"device_id": did}, initiator_admin=admin, session_token=token,
        )
    except (PermissionError, ValueError) as exc:
        QMessageBox.warning(shell, "Request Not Recorded", str(exc))
        return
    QMessageBox.information(
        shell, "Admission Requested",
        f"Request {services.approval_code(aid, now_str())} was submitted.\n\n"
        "The request is waiting for the Primary Administrator's single approval in the Approval Centre.",
    )
    shell.refresh_current()
    shell.refresh_badges()


def _request_revocation(shell, did: int) -> None:
    db = get_db()
    dev = db.one("SELECT * FROM devices WHERE id=?", (did,))
    if not dev:
        return
    if dev.get("user_id") == shell.user["id"]:
        QMessageBox.warning(shell, "Not Allowed",
                            "You cannot request revocation of your own bound administrator workstation.")
        return
    reason, ok = QInputDialog.getText(
        shell, "Request Device Revocation",
        f"Reason for revoking trust and network authorization for {dev['name']} ({dev.get('address')}):",
    )
    if not ok:
        return
    reason = (reason or "").strip() or "Revocation requested by administrator."
    admin = shell.user
    from ..auth import require_reauth
    token = require_reauth(shell, shell, f"requesting revocation of {dev['name']}")
    if not token:
        return
    try:
        aid = services.create_approval(
            "Device Revocation", admin["name"], admin["id"], dev["name"],
            f"Revoke trust and network authorization for {dev['name']} "
            f"(Device ID: {dev.get('device_id') or dev.get('address')}). Reason: {reason}",
            payload={"device_id": did, "reason": reason}, initiator_admin=admin, session_token=token,
        )
    except (PermissionError, ValueError) as exc:
        QMessageBox.warning(shell, "Request Not Recorded", str(exc))
        return
    QMessageBox.information(
        shell, "Revocation Requested",
        f"Request {services.approval_code(aid, now_str())} is waiting for Primary Administrator approval before the device is revoked.",
    )
    shell.refresh_current()
    shell.refresh_badges()


def _info_banner(text: str) -> QFrame:
    info = QFrame()
    info.setObjectName("banner")
    info.setProperty("tone", "info")
    il = QHBoxLayout(info)
    il.setContentsMargins(13, 10, 13, 10)
    il.setSpacing(9)
    il.addWidget(theme.icon_label("verified_user", theme.BLUE, 18), 0, Qt.AlignTop)
    col = QVBoxLayout()
    col.setSpacing(2)
    t = QLabel("Bluetooth Discoverability vs. Network Authorization")
    t.setObjectName("bannerHeading")
    col.addWidget(t)
    d = QLabel(text)
    d.setObjectName("bannerText")
    d.setWordWrap(True)
    col.addWidget(d)
    il.addLayout(col, 1)
    return info


class ContactsPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.filter_key = "all"
        self.search_text = ""
        self._discovered: list[dict] = []
        self._list_holder: QVBoxLayout | None = None

    def set_status(self, text: str, tone: str = "info"):
        if hasattr(self, "status_banner"):
            self.status_banner.set_message(text, tone)

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        refresh_btn = widgets.make_button("Refresh Device List", "refresh", "secondary",
                                          on_click=self.refresh_devices, icon_color=theme.BLUE)
        self.body.addWidget(page_header(
            "Contacts & Devices",
            "View authorized network contacts and manage your connected and trusted Bluetooth computers.",
            [refresh_btn],
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)
        self.body.addWidget(_info_banner(
            "A nearby Bluetooth computer is not automatically trusted or authorized. Only administrator-approved "
            "computers appear as authorized network members, and unapproved devices cannot access your shared files."))

        controls = QHBoxLayout()
        controls.setSpacing(10)
        tabs = widgets.FilterTabs([("all", "All"), ("online", "Online"), ("offline", "Offline"),
                                   ("trusted", "Trusted")], self.filter_key)
        tabs.changed.connect(self._set_filter)
        self.tabs = tabs
        controls.addWidget(tabs, 1)
        self.search = widgets.SearchBox("Search devices or owners…")
        if self.search_text:
            self.search.blockSignals(True)
            self.search.setText(self.search_text)
            self.search.blockSignals(False)
        self.search.textChanged.connect(self._set_search)
        controls.addWidget(self.search)
        self.body.addLayout(controls)

        self._list_holder = QVBoxLayout()
        self._list_holder.setSpacing(12)
        self.body.addLayout(self._list_holder)
        self.body.addStretch()
        self._rebuild_list()

    def _rebuild_list(self) -> None:
        if self._list_holder is None:
            return
        widgets.clear_layout(self._list_holder)
        shell = self.shell
        devices = get_db().query("SELECT * FROM devices ORDER BY authorized DESC, trusted DESC, online DESC, name ASC")
        shown = []
        for dev in devices:
            key = self.filter_key
            if key == "online" and not dev.get("online"):
                continue
            if key == "offline" and dev.get("online"):
                continue
            if key == "trusted" and not dev.get("trusted"):
                continue
            if self.search_text:
                hay = f"{dev['name']} {dev.get('owner_name') or ''} {dev.get('address') or ''} {dev.get('role') or ''}".lower()
                if self.search_text not in hay:
                    continue
            shown.append(dev)
        if shown:
            for dev in shown:
                self._list_holder.addWidget(_device_card(shell, dev, admin=False))
        else:
            self._list_holder.addWidget(empty_state(
                "devices_off", "No Devices Available",
                "No Bluetooth computers match your current search or filter. "
                "Try refreshing the device list or clearing your filters.",
            ))

    def _set_filter(self, key: str):
        self.filter_key = key
        self._rebuild_list()

    def _set_search(self, text: str):
        self.search_text = text.strip().lower()
        self._rebuild_list()

    def refresh_devices(self):
        shell = self.shell
        if not shell.bt.available and shell.bt.mode != "tcp":
            self.set_status(f"Bluetooth transport unavailable: {shell.bt.availability_reason}", "warning")
            return
        self.set_status("Scanning for nearby Bluetooth devices (Windows inquiry) and refreshing statuses…", "info")
        shell.bt.discover(inspect_only=False)

    def show_discovered(self, found: list[dict]):
        self._discovered = found
        if not found:
            self.set_status("Device list refreshed. No nearby discoverable Bluetooth radios were found. "
                            "Bluetooth availability and authorization statuses are up to date.", "info")
        else:
            names = ", ".join(d["name"] for d in found[:4])
            more = f" (+{len(found) - 4} more)" if len(found) > 4 else ""
            self.set_status(f"Nearby Bluetooth radios found: {names}{more}. "
                            "They are not authorized network members until admitted by administrators.", "info")


class NetworkDevicesPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.filter_key = "all"
        self.search_text = ""
        self.discovered: list[dict] = []
        self._pending_holder: QVBoxLayout | None = None
        self._list_holder: QVBoxLayout | None = None

    def set_status(self, text: str, tone: str = "info"):
        if hasattr(self, "status_banner"):
            self.status_banner.set_message(text, tone)

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        db = get_db()
        discover_btn = widgets.make_button("Discover Nearby Devices", "bluetooth", "primary",
                                           on_click=self.discover, icon_color="#FFFFFF")
        add_btn = widgets.make_button("Add Device Manually", "devices", "secondary",
                                      on_click=self.add_manual, icon_color=theme.BLUE)
        self.body.addWidget(page_header(
            "Network & Devices",
            "Discover Bluetooth radios, review trusted computers, and request device admission or revocation through Primary Administrator approval.",
            [add_btn, discover_btn],
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)
        self.body.addWidget(_info_banner(
            "A nearby Bluetooth computer is not automatically trusted or authorized. Every admission or "
            "revocation request requires Primary Administrator approval."))

        devices = db.query("SELECT * FROM devices ORDER BY authorized DESC, trusted DESC, online DESC, name ASC")
        trusted = [d for d in devices if d.get("authorized") and d.get("trusted")]
        online = [d for d in devices if d.get("online")]
        pending_dev = [d for d in devices if not d.get("authorized")]
        tiles = QHBoxLayout()
        tiles.setSpacing(14)
        for title, value, note, ic in (
            ("Total Devices", len(devices), "Known Bluetooth workstations", "devices"),
            ("Trusted & Authorized", len(trusted), "Approved network members", "verified_user"),
            ("Currently Online", len(online), "Reachable over Bluetooth", "bluetooth"),
            ("Pending Admission", len(pending_dev), "Not authorized yet", "schedule"),
        ):
            tiles.addWidget(widgets.StatTile(title, value, note, ic), 1)
        self.body.addLayout(tiles)

        if self.discovered:
            dcard = Card("Nearby Bluetooth Radios (Windows Inquiry)",
                         "Detected by this computer's Bluetooth adapter. These are not authorized network members.")
            for item in self.discovered:
                row = QFrame()
                row.setObjectName("listRow")
                rl = QHBoxLayout(row)
                rl.setContentsMargins(12, 9, 12, 9)
                rl.setSpacing(10)
                rl.addWidget(theme.icon_label("bluetooth", theme.BLUE, 18))
                col = QVBoxLayout()
                col.setSpacing(0)
                nm = QLabel(item.get("name") or "Unnamed Bluetooth device")
                nm.setObjectName("rowTitle")
                col.addWidget(nm)
                sub = QLabel(f"{item.get('address', '')} · "
                             + ("Connected" if item.get("connected") else
                                ("Paired / Remembered" if item.get("remembered") else "Discovered nearby")))
                sub.setObjectName("mutedSmall")
                col.addWidget(sub)
                rl.addLayout(col, 1)
                existing = services.device_by_address(item.get("address") or "")
                if existing and existing.get("authorized"):
                    rl.addWidget(Pill("Already Authorized", "success", "verified_user"))
                elif existing:
                    rl.addWidget(widgets.make_button("Request Admission", "verified_user", "softPrimary",
                                                     on_click=lambda _=False, did=existing["id"]: _request_admission(shell, did),
                                                     icon_color=theme.BLUE))
                else:
                    rl.addWidget(widgets.make_button("Add && Request Admission", "verified_user", "softPrimary",
                                                     on_click=lambda _=False, it=item: self._request_new_device(it),
                                                     icon_color=theme.BLUE))
                dcard.add(row)
            self.body.addWidget(dcard)

        controls = QHBoxLayout()
        controls.setSpacing(10)
        tabs = widgets.FilterTabs([("all", "All"), ("trusted", "Trusted"), ("untrusted", "Untrusted"),
                                   ("online", "Online")], self.filter_key)
        tabs.changed.connect(self._set_filter)
        self.tabs = tabs
        controls.addWidget(tabs, 1)
        self.search = widgets.SearchBox("Search devices, owners, addresses…")
        if self.search_text:
            self.search.blockSignals(True)
            self.search.setText(self.search_text)
            self.search.blockSignals(False)
        self.search.textChanged.connect(self._set_search)
        controls.addWidget(self.search)
        self.body.addLayout(controls)

        self._pending_holder = QVBoxLayout()
        self.body.addLayout(self._pending_holder)
        self._list_holder = QVBoxLayout()
        self._list_holder.setSpacing(12)
        self.body.addLayout(self._list_holder)
        self.body.addStretch()
        self._rebuild_pending()
        self._rebuild_list()

    def _rebuild_pending(self) -> None:
        if self._pending_holder is None:
            return
        widgets.clear_layout(self._pending_holder)
        db = get_db()
        pending_rows = db.query(
            "SELECT * FROM approvals WHERE request_type IN ('New Device Admission','Device Revocation') "
            "AND status IN ('Pending First Approval') ORDER BY id DESC")
        if not pending_rows:
            return
        pcard = Card("Pending Device Requests", "Device admission and revocation requires Primary Administrator approval.",
                     right_widget=widgets.link_button("Open Approval Centre", lambda: self.shell.navigate("approvals")))
        table = widgets.make_table(["Request ID", "Request Type", "Target", "Requester", "Status"],
                                   column_widths={0: 120, 1: 160, 2: 190, 3: 140, 4: 200}, stretch_col=2)
        table.setRowCount(len(pending_rows))
        for i, a in enumerate(pending_rows):
            widgets.table_cell(table, i, 0, services.approval_code(a["id"], a["created_at"]), color=theme.BLUE, bold=True)
            widgets.table_cell(table, i, 1, a["request_type"])
            widgets.table_cell(table, i, 2, a["target"], bold=True)
            widgets.table_cell(table, i, 3, a["requester"])
            widgets.table_pill(table, i, 4, a["status"])
        table.setMinimumHeight(44 * len(pending_rows) + 44)
        pcard.add(table)
        self._pending_holder.addWidget(pcard)

    def _rebuild_list(self) -> None:
        if self._list_holder is None:
            return
        widgets.clear_layout(self._list_holder)
        devices = get_db().query("SELECT * FROM devices ORDER BY authorized DESC, trusted DESC, online DESC, name ASC")
        shown = []
        for dev in devices:
            if self.filter_key == "trusted" and not dev.get("trusted"):
                continue
            if self.filter_key == "untrusted" and dev.get("trusted"):
                continue
            if self.filter_key == "online" and not dev.get("online"):
                continue
            if self.search_text:
                hay = f"{dev['name']} {dev.get('owner_name') or ''} {dev.get('address') or ''} {dev.get('device_id') or ''}".lower()
                if self.search_text not in hay:
                    continue
            shown.append(dev)
        if shown:
            for dev in shown:
                self._list_holder.addWidget(_device_card(self.shell, dev, admin=True))
        else:
            self._list_holder.addWidget(empty_state(
                "devices_off", "No Devices Match",
                "Adjust the filter or search query, or discover nearby Bluetooth devices."))

    def _set_filter(self, key: str):
        self.filter_key = key
        self._rebuild_list()

    def _set_search(self, text: str):
        self.search_text = text.strip().lower()
        self._rebuild_list()

    def discover(self):
        shell = self.shell
        if not shell.bt.available and shell.bt.mode != "tcp":
            self.set_status(f"Bluetooth transport unavailable: {shell.bt.availability_reason}", "warning")
            return
        self.set_status("Scanning for nearby Bluetooth radios using the Windows Bluetooth inquiry…", "info")
        shell.bt.discover(inspect_only=False)

    def show_discovered(self, found: list[dict]):
        self.discovered = found
        self.refresh()
        if found:
            self.status_banner.set_message(
                f"Windows Bluetooth inquiry found {len(found)} nearby radio(s). Request admission to authorize one.", "info")
        else:
            self.status_banner.set_message(
                "No nearby discoverable Bluetooth radios were found. Make sure the remote computer has Bluetooth on and is discoverable.", "info")

    def add_manual(self):
        shell = self.shell
        name, ok = QInputDialog.getText(shell, "Add Bluetooth Device", "Computer name:")
        if not ok or not (name or "").strip():
            return
        address, ok = QInputDialog.getText(shell, "Add Bluetooth Device",
                                           "Bluetooth address (AA:BB:CC:DD:EE:FF) or host:port in test mode:")
        if not ok or not (address or "").strip():
            return
        addr = address.strip().upper()
        if shell.bt.mode != "tcp":
            parts = addr.replace("-", ":").split(":")
            if len(parts) != 6 or any(len(p) != 2 for p in parts):
                QMessageBox.warning(shell, "Invalid Address", "Enter a Bluetooth address like AA:BB:CC:DD:EE:FF.")
                return
        db = get_db()
        if services.device_by_address(addr):
            QMessageBox.information(shell, "Device Exists", "A device with that address is already in the directory.")
            return
        owner, ok = QInputDialog.getText(shell, "Add Bluetooth Device", "Owner name (optional):")
        if not ok:
            owner = ""
        did = db.execute(
            "INSERT INTO devices(user_id,name,owner_name,role,address,device_id,trusted,authorized,online,notes,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (None, name.strip(), (owner or "").strip() or name.strip(), "Regular User", addr,
             "BT-" + addr.replace(":", "").replace(".", "")[-12:], 0, 0, 0,
             "Added manually by an administrator; awaiting Primary Administrator admission.", now_str()),
        )
        self.set_status(f"{name.strip()} added as an unauthorized device. Request admission to authorize it.", "info")
        _request_admission(shell, did)

    def _request_new_device(self, item: dict):
        shell = self.shell
        db = get_db()
        addr = (item.get("address") or "").upper()
        name = item.get("name") or "Bluetooth Device"
        existing = services.device_by_address(addr)
        if existing:
            _request_admission(shell, existing["id"])
            return
        did = db.execute(
            "INSERT INTO devices(user_id,name,owner_name,role,address,device_id,trusted,authorized,online,notes,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (None, name, "Unknown owner", "Regular User", addr, "BT-" + addr.replace(":", "")[-12:],
             0, 0, 0, "Discovered via Windows Bluetooth inquiry; awaiting admission.", now_str()),
        )
        _request_admission(shell, did)
