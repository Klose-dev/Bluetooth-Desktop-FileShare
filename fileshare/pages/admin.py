"""Administrator pages: users, approval centre, Safe Mode, audit logs and profile."""
from __future__ import annotations

import hashlib
import html
import json
import platform

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QDialog, QFrame, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
    QMessageBox, QTextEdit, QVBoxLayout, QWidget,
)

from .. import security, services, theme, widgets
from ..db import get_db, now_str
from ..widgets import Avatar, Banner, Card, Pill, ScrollablePage, empty_state, page_header


def _admin_authority_note() -> QFrame:
    box = QFrame()
    box.setObjectName("banner")
    box.setProperty("tone", "info")
    lay = QHBoxLayout(box)
    lay.setContentsMargins(13, 10, 13, 10)
    lay.setSpacing(9)
    lay.addWidget(theme.icon_label("verified_user", theme.BLUE, 18), 0, Qt.AlignTop)
    col = QVBoxLayout()
    col.setSpacing(2)
    t = QLabel("Primary Administrator Governance Enforced")
    t.setObjectName("bannerHeading")
    col.addWidget(t)
    d = QLabel("The primary administrator controls account admissions, role changes, suspensions, device "
               "admission/revocation and Safe Mode changes.")
    d.setObjectName("bannerText")
    d.setWordWrap(True)
    col.addWidget(d)
    lay.addLayout(col, 1)
    return box


def _pending_request_for(db, rtype: str, key: str, value) -> dict | None:
    rows = db.query(
        "SELECT * FROM approvals WHERE request_type=? AND status IN "
        "('Pending First Approval') ORDER BY id DESC", (rtype,))
    for r in rows:
        try:
            payload = json.loads(r.get("payload") or "{}")
        except Exception:
            payload = {}
        if payload.get(key) == value:
            return r
    return None


def _create_admin_request(shell, rtype: str, target: str, details: str, payload: dict) -> int | None:
    """Create an administrator-initiated request after fresh re-authentication."""
    from ..auth import require_reauth
    admin = shell.user
    token = require_reauth(shell, shell, f"initiating “{rtype}” for {target}")
    if not token:
        return None
    try:
        return services.create_approval(rtype, admin["name"], admin["id"], target, details,
                                        payload=payload, initiator_admin=admin, session_token=token)
    except PermissionError as exc:
        QMessageBox.warning(shell, "Not Authorized", str(exc))
        return None
    except ValueError as exc:
        QMessageBox.warning(shell, "Invalid Request", str(exc))
        return None


# ===================================================================== Users
class AdminUsersPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.status_filter = "all"
        self.role_filter = "All Roles"
        self.search_text = ""
        self.selected_uid: int | None = None
        self._list_holder: QVBoxLayout | None = None
        self._detail_holder: QVBoxLayout | None = None

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        db = get_db()
        open_btn = widgets.make_button("Open Approval Centre", "gavel", "primary",
                                       on_click=lambda: shell.navigate("approvals"), icon_color="#FFFFFF")
        self.body.addWidget(page_header(
            "User Management",
            "Manage network member accounts, designated administrator roles, pending admissions, and account suspensions.",
            [open_btn],
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)
        self.body.addWidget(_admin_authority_note())

        users = db.query("SELECT * FROM users ORDER BY id ASC")
        admins = [u for u in users if u["role"] == "Administrator" and u["status"] == "Active"]
        pending_n = sum(1 for u in users if u["status"] == "Pending")
        suspended_n = sum(1 for u in users if u["status"] == "Suspended")
        active_n = sum(1 for u in users if u["status"] == "Active")
        tiles = QHBoxLayout()
        tiles.setSpacing(14)
        for title, value, note, ic in (
            ("Total Accounts", len(users), "Network directory", "group"),
            ("Active Accounts", active_n, "Approved & enabled", "verified_user"),
            ("Primary Administrator", "Active" if admins else "Missing", "Single-control governance", "admin"),
            ("Pending Admissions", pending_n, "Awaiting administrator action", "schedule"),
            ("Suspended Accounts", suspended_n, "Access revoked", "block"),
        ):
            tiles.addWidget(widgets.StatTile(title, value, note, ic), 1)
        self.body.addLayout(tiles)

        controls = QHBoxLayout()
        controls.setSpacing(8)
        tabs = widgets.FilterTabs([
            ("all", f"All Users ({len(users)})"),
            ("Active", f"Active ({active_n})"),
            ("Pending", f"Pending Admission ({pending_n})"),
            ("Suspended", f"Suspended ({suspended_n})"),
            ("Rejected", f"Rejected ({sum(1 for u in users if u['status'] == 'Rejected')})"),
        ], self.status_filter)
        tabs.changed.connect(self._set_status_filter)
        self.tabs = tabs
        controls.addWidget(tabs, 1)
        self.role_combo = QComboBox()
        self.role_combo.addItems(["All Roles", "Administrators", "Regular Users"])
        self.role_combo.setCurrentText(self.role_filter)
        self.role_combo.setMinimumWidth(150)
        self.role_combo.currentTextChanged.connect(self._set_role_filter)
        controls.addWidget(self.role_combo)
        self.search = widgets.SearchBox("Search accounts or email…")
        if self.search_text:
            self.search.blockSignals(True)
            self.search.setText(self.search_text)
            self.search.blockSignals(False)
        self.search.textChanged.connect(self._set_search)
        controls.addWidget(self.search)
        self.body.addLayout(controls)

        self._list_holder = QVBoxLayout()
        self.body.addLayout(self._list_holder)
        self._detail_holder = QVBoxLayout()
        self.body.addLayout(self._detail_holder)
        self.body.addStretch()
        self._rebuild()

    def _set_status_filter(self, key: str):
        self.status_filter = key
        self._rebuild()

    def _set_role_filter(self, text: str):
        self.role_filter = text
        self._rebuild()

    def _set_search(self, text: str):
        self.search_text = text.strip().lower()
        self._rebuild()

    def _rebuild(self):
        if self._list_holder is None:
            return
        widgets.clear_layout(self._list_holder)
        db = get_db()
        all_users = db.query("SELECT * FROM users ORDER BY id ASC")
        users = []
        for u in all_users:
            if self.status_filter != "all" and u["status"] != self.status_filter:
                continue
            if self.role_filter == "Administrators" and u["role"] != "Administrator":
                continue
            if self.role_filter == "Regular Users" and u["role"] == "Administrator":
                continue
            if self.search_text:
                hay = f"{u['name']} {u['email']} {u['username']} {u.get('computer_name') or ''}".lower()
                if self.search_text not in hay:
                    continue
            users.append(u)
        if self.selected_uid is not None and not any(u["id"] == self.selected_uid for u in users):
            self.selected_uid = None

        list_card = Card("Network Directory", f"Showing {len(users)} of {len(all_users)} accounts. Select an account to inspect details and actions.")
        if not users:
            list_card.add(empty_state("group", "No matching user accounts",
                                      "Adjust your search query or status filter to view network members."))
        else:
            device_map = {}
            for d in db.query("SELECT * FROM devices WHERE user_id IS NOT NULL ORDER BY id"):
                device_map.setdefault(d["user_id"], d)
            table = widgets.make_table(["Account", "Role", "Device", "Status", "Inspect"],
                                       column_widths={0: 250, 1: 178, 2: 150, 3: 180, 4: 90},
                                       stretch_col=0, row_height=46)
            table.setRowCount(len(users))
            for i, u in enumerate(users):
                you = " (You)" if u["id"] == self.shell.user["id"] else ""
                acct = QWidget()
                al = QHBoxLayout(acct)
                al.setContentsMargins(4, 0, 4, 0)
                al.setSpacing(8)
                al.addWidget(Avatar(u["name"], 28))
                col = QVBoxLayout()
                col.setContentsMargins(0, 0, 0, 0)
                col.setSpacing(0)
                nm = QLabel(u["name"] + you)
                nm.setObjectName("rowTitle")
                col.addWidget(nm)
                em = QLabel(u["email"])
                em.setObjectName("mutedSmall")
                col.addWidget(em)
                al.addLayout(col, 1)
                widgets.table_widget_cell(table, i, 0, acct)
                role_text = u.get("admin_title") or ("Regular User" if u["role"] == "Regular User" else "Administrator")
                widgets.table_cell(table, i, 1, role_text)
                dev = device_map.get(u["id"])
                widgets.table_cell(table, i, 2, dev["name"] if dev else (u.get("computer_name") or "—"))
                status = u["status"]
                widgets.table_cell(table, i, 3, "Pending Admission" if status == "Pending" else status,
                                   color=theme.AMBER if status == "Pending" else (theme.RED if status == "Suspended" else theme.GREEN),
                                   bold=True)
                widgets.table_widget_cell(table, i, 4, widgets.link_button(
                    "Details", lambda _=False, uid=u["id"]: self.select_user(uid)))
                table.setRowHeight(i, 48)
            table.setMinimumHeight(48 * len(users) + 44)
            table.cellClicked.connect(lambda r, c: self.select_user(users[r]["id"]) if 0 <= r < len(users) else None)
            list_card.add(table)
        self._list_holder.addWidget(list_card)
        self._rebuild_detail()

    def select_user(self, uid: int):
        self.selected_uid = uid
        self._rebuild()

    def _pending_registration(self, db, uid: int) -> dict | None:
        return _pending_request_for(db, "New User Registration", "user_id", uid)

    def _rebuild_detail(self):
        if self._detail_holder is None:
            return
        widgets.clear_layout(self._detail_holder)
        db = get_db()
        if self.selected_uid is None:
            return
        u = db.one("SELECT * FROM users WHERE id=?", (self.selected_uid,))
        if not u:
            return
        dev = db.one("SELECT * FROM devices WHERE user_id=? ORDER BY id LIMIT 1", (u["id"],))
        card = Card("Account Details", right_widget=Pill(u["status"], "success" if u["status"] == "Active" else
                                                         ("warning" if u["status"] == "Pending" else "danger"),
                                                         "check_circle" if u["status"] == "Active" else "schedule"))
        top = QHBoxLayout()
        top.setSpacing(12)
        top.addWidget(Avatar(u["name"], 48))
        col = QVBoxLayout()
        col.setSpacing(2)
        nm = QLabel(u["name"] + (" (You)" if u["id"] == self.shell.user["id"] else ""))
        nm.setObjectName("dialogTitle")
        col.addWidget(nm)
        em = QLabel(u["email"])
        em.setObjectName("muted")
        col.addWidget(em)
        top.addLayout(col, 1)
        card.add_layout(top)

        grid = QHBoxLayout()
        grid.setSpacing(14)
        left = QVBoxLayout()
        left.setSpacing(3)
        left.addWidget(widgets.section_label("Account Record"))
        for label, value in (
            ("User ID", services.user_code(u["id"])),
            ("Username", u["username"]),
            ("Email", u["email"]),
            ("Role", u.get("admin_title") or u["role"]),
            ("Assigned Device", dev["name"] if dev else (u.get("computer_name") or "—")),
            ("Device ID / Address", (dev.get("address") or dev.get("device_id") or "—") if dev else "—"),
            ("Device Trust", ("Trusted" if dev.get("trusted") else "Not Trusted") if dev else "—"),
            ("Member Since", services.fmt_datetime(u["created_at"])),
        ):
            left.addWidget(widgets.info_row(label, value))
        grid.addLayout(left, 1)

        right = QVBoxLayout()
        right.setSpacing(8)
        right.addWidget(widgets.section_label("Account Actions"))
        me = self.shell.user
        is_self = u["id"] == me["id"]
        admin_count = len(db.query("SELECT id FROM users WHERE role='Administrator' AND status='Active'"))

        if u["status"] == "Pending":
            pend = self._pending_registration(db, u["id"])
            if pend:
                def review(aid=pend["id"]):
                    self.shell.navigate("approvals")
                    page = self.shell.pages.get("approvals")
                    if page is not None:
                        page.focus_request(aid)
                right.addWidget(widgets.make_button("Review Registration Request", "gavel", "primary",
                                                    on_click=review, icon_color="#FFFFFF"))
                right.addWidget(widgets.info_row("Pending Request", f"{services.approval_code(pend['id'], pend['created_at'])} · {pend['status']}"))
            else:
                def request_admission():
                    did = dev["id"] if dev else None
                    if not did:
                        QMessageBox.information(self.shell, "No Device", "This account has no workstation record yet.")
                        return
                    aid = _create_admin_request(
                        self.shell, "New Device Admission", dev["name"],
                        f"Admit {dev['name']} ({dev.get('address') or 'no address'}) as an authorized network device for {u['name']}.",
                        {"device_id": did})
                    self._after_request(aid)
                right.addWidget(widgets.make_button("Request Device Admission", "verified_user", "primary",
                                                    on_click=request_admission, icon_color="#FFFFFF"))
            right.addWidget(widgets.make_button("Request Rejection", "block", "dangerButton",
                                                on_click=lambda: self._request_rejection(u)))

        elif u["status"] == "Suspended":
            def reactivate():
                aid = _create_admin_request(
                    self.shell, "User Reactivation", u["name"],
                    f"Reactivate account access for {u['name']} ({u['email']}) after review.",
                    {"user_id": u["id"]})
                self._after_request(aid)
            right.addWidget(widgets.make_button("Request Reactivation", "check_circle", "primary",
                                                on_click=reactivate, icon_color="#FFFFFF"))
        elif u["status"] == "Active":
            if is_self:
                right.addWidget(widgets.info_row("Suspension", "You cannot request suspension of your own account."))
            else:
                def suspend():
                    reason, ok = QInputDialog.getText(self.shell, "Request Suspension",
                                                      f"Reason for suspending {u['name']}:")
                    if not ok:
                        return
                    reason = (reason or "").strip() or "Suspension requested under network policy."
                    aid = _create_admin_request(
                        self.shell, "User Suspension", u["name"],
                        f"Suspend account access for {u['name']} ({u['email']}). Reason: {reason}",
                        {"user_id": u["id"]})
                    self._after_request(aid)
                right.addWidget(widgets.make_button("Request Suspension", "block", "dangerButton",
                                                    on_click=suspend))
            if u["role"] != "Administrator":
                already = _pending_request_for(db, "Administrator Role Change", "user_id", u["id"])
                if already:
                    right.addWidget(widgets.info_row("Role Change", f"Pending · {services.approval_code(already['id'], already['created_at'])}"))
                elif admin_count >= 2:
                    right.addWidget(widgets.info_row("Role Change", "Single-administrator mode is enabled."))
                else:
                    def promote():
                        aid = _create_admin_request(
                            self.shell, "Administrator Role Change", u["name"],
                            f"Assign {u['name']} ({u['email']}) as the primary administrator.",
                            {"user_id": u["id"], "admin_title": "Primary Administrator"})
                        self._after_request(aid)
                    right.addWidget(widgets.make_button("Request Role Change", "admin", "secondary",
                                                        on_click=promote, icon_color=theme.BLUE))
            else:
                already = _pending_request_for(db, "Administrator Role Change", "user_id", u["id"])
                if already:
                    right.addWidget(widgets.info_row("Role Change", f"Pending · {services.approval_code(already['id'], already['created_at'])}"))
        else:
            right.addWidget(widgets.info_row("Account Status", "This registration was rejected. No actions are available."))
        if dev and dev.get("user_id") is None:
            pass
        right.addStretch()
        grid.addLayout(right, 1)
        card.add_layout(grid)
        if u["status"] == "Pending":
            card.add_text("New registrations and device admissions are never activated automatically. The primary "
                          "administrator reviews and approves the request in the Approval Centre.")
        elif u["role"] == "Administrator":
            card.add_text("The primary administrator may approve requests directly. All decisions remain signed and "
                          "recorded in the audit log.")
        self._detail_holder.addWidget(card)

    def _after_request(self, aid: int | None):
        if not aid:
            return
        self.status_banner.set_message(
            f"Request {services.approval_code(aid, now_str())} submitted for primary administrator approval.", "success")
        self.shell.refresh_badges()
        self._rebuild()
        self.status_banner.set_message(
            f"Request {services.approval_code(aid, now_str())} submitted for administrator review.",
            "success")

    def _request_rejection(self, u: dict):
        db = get_db()
        pend = self._pending_registration(db, u["id"])
        if not pend:
            QMessageBox.information(self.shell, "No Pending Request", "There is no pending registration request for this account.")
            return
        reason, ok = QInputDialog.getText(self.shell, "Reject Registration",
                                          f"Reason for rejecting {u['name']}'s registration (optional):")
        if not ok:
            return
        from ..auth import require_reauth
        token = require_reauth(self.shell, self.shell, f"rejecting the registration of {u['name']}")
        if not token:
            return
        ok2, msg = services.reject_request(pend["id"], self.shell.user, reason or "", session_token=token)
        if not ok2:
            QMessageBox.warning(self.shell, "Could Not Reject", msg)
            return
        self.refresh()
        self.status_banner.set_message(f"Registration for {u['name']} was rejected.", "warning")
        self.shell.refresh_badges()


# ============================================================= Approval Centre
APPROVAL_TYPES = [
    "All Categories", "New User Registration", "New Device Admission", "Administrator Role Change",
    "Device Revocation", "Security Policy Change", "Safe Mode Activation", "Safe Mode Deactivation",
    "User Suspension", "User Reactivation",
]


class ApprovalCentrePage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.tab = "pending"
        self.category = "All Categories"
        self.selected_aid: int | None = None
        self._list_holder: QVBoxLayout | None = None
        self._detail_holder: QVBoxLayout | None = None

    def focus_request(self, aid: int):
        appr = get_db().one("SELECT * FROM approvals WHERE id=?", (aid,))
        self.tab = "pending" if appr and appr["status"] in services.PENDING_STATUSES else "history"
        self.selected_aid = aid
        self.refresh()

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        db = get_db()
        pending_n = services.pending_approval_count()
        pill = Pill("Primary Administrator Control", "purple", "lock")
        self.body.addWidget(page_header(
            "Administrator Approval Centre",
            "Review and verify sensitive administrative requests. One primary administrator approval is required before execution.",
            [pill],
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)

        policy = QFrame()
        policy.setObjectName("banner")
        policy.setProperty("tone", "info")
        pl = QHBoxLayout(policy)
        pl.setContentsMargins(13, 10, 13, 10)
        pl.setSpacing(9)
        pl.addWidget(theme.icon_label("verified_user", theme.BLUE, 18), 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        admins = db.query("SELECT * FROM users WHERE role='Administrator' AND status='Active' ORDER BY id")
        names = " & ".join(a["name"] for a in admins[:2]) if admins else "Designated Administrators"
        t = QLabel(f"Primary-Administrator Policy Enforced ({names})")
        t.setObjectName("bannerHeading")
        col.addWidget(t)
        d = QLabel("Pending requests are reviewed by the primary administrator. Approvals, rejections, and execution "
                   "are signed and written to the audit log.")
        d.setObjectName("bannerText")
        d.setWordWrap(True)
        col.addWidget(d)
        pl.addLayout(col, 1)
        self.body.addWidget(policy)

        controls = QHBoxLayout()
        controls.setSpacing(8)
        tabs = widgets.FilterTabs([("pending", f"Pending Requests ({pending_n})"), ("history", "View Approval History")],
                                  self.tab)
        tabs.changed.connect(self._set_tab)
        self.tabs = tabs
        controls.addWidget(tabs, 1)
        combo = QComboBox()
        combo.addItems(APPROVAL_TYPES)
        combo.setCurrentText(self.category)
        combo.setMinimumWidth(210)
        combo.currentTextChanged.connect(self._set_category)
        controls.addWidget(combo)
        self.body.addLayout(controls)

        self._list_holder = QVBoxLayout()
        self.body.addLayout(self._list_holder)
        self._detail_holder = QVBoxLayout()
        self.body.addLayout(self._detail_holder)
        self.body.addStretch()
        self._rebuild()

    def _set_tab(self, key: str):
        self.tab = key
        self.selected_aid = None
        self._rebuild()

    def _set_category(self, text: str):
        self.category = text
        self._rebuild()

    def _visible_rows(self) -> list[dict]:
        db = get_db()
        if self.tab == "pending":
            rows = db.query("SELECT * FROM approvals WHERE status IN ('Pending First Approval') ORDER BY id DESC")
        else:
            rows = db.query("SELECT * FROM approvals WHERE status NOT IN ('Pending First Approval') ORDER BY id DESC")
        if self.category != "All Categories":
            rows = [r for r in rows if r["request_type"] == self.category]
        return rows

    def _rebuild(self):
        if self._list_holder is None:
            return
        widgets.clear_layout(self._list_holder)
        rows = self._visible_rows()
        if self.selected_aid is not None and not any(r["id"] == self.selected_aid for r in rows):
            self.selected_aid = None
        if self.selected_aid is None and rows and self.tab == "pending":
            self.selected_aid = rows[0]["id"]

        card = Card("Pending Requests" if self.tab == "pending" else "Approval History",
                    "Select a request to review its details and administrator verification record.")
        if not rows:
            card.add(empty_state("gavel", "No pending requests" if self.tab == "pending" else "No resolved requests",
                                 "Adjust the category filter or switch tabs to view other approval records."))
        else:
            table = widgets.make_table(
                ["Request ID", "Request Type", "Requesting Admin or User", "Date Submitted",
                 "Current Approval Status", "Decision", "Action"],
                column_widths={0: 120, 1: 165, 2: 155, 3: 112, 4: 200, 5: 130, 6: 72},
                stretch_col=1, row_height=46)
            table.setRowCount(len(rows))
            for i, a in enumerate(rows):
                widgets.table_cell(table, i, 0, services.approval_code(a["id"], a["created_at"]), color=theme.BLUE, bold=True)
                widgets.table_cell(table, i, 1, a["request_type"], bold=True)
                widgets.table_cell(table, i, 2, a["requester"], tooltip=a["details"])
                full_dt = services.fmt_datetime(a["created_at"])
                widgets.table_cell(table, i, 3, full_dt.split(" · ")[0], tooltip=full_dt)
                widgets.table_pill(table, i, 4, a["status"])
                widgets.table_cell(table, i, 5, "Awaiting decision" if a["status"] == "Pending First Approval" else
                                   ("Approved" if a["status"] == "Approved" else "Closed"))
                widgets.table_widget_cell(table, i, 6, widgets.link_button(
                    "Review" if a["status"] in services.PENDING_STATUSES else "Inspect",
                    lambda _=False, aid=a["id"]: self.select_approval(aid)))
                table.setRowHeight(i, 48)
            table.setMinimumHeight(48 * len(rows) + 44)
            table.cellClicked.connect(lambda r, c: self.select_approval(rows[r]["id"]) if 0 <= r < len(rows) else None)
            card.add(table)
        self._list_holder.addWidget(card)
        self._rebuild_detail()

    def select_approval(self, aid: int):
        self.selected_aid = aid
        self._rebuild()

    def _rebuild_detail(self):
        if self._detail_holder is None:
            return
        widgets.clear_layout(self._detail_holder)
        if self.selected_aid is None:
            return
        db = get_db()
        a = db.one("SELECT * FROM approvals WHERE id=?", (self.selected_aid,))
        if not a:
            return
        pending = a["status"] in services.PENDING_STATUSES
        card = Card("Request Review", right_widget=None)
        head = QHBoxLayout()
        col = QVBoxLayout()
        col.setSpacing(2)
        code = services.approval_code(a["id"], a["created_at"])
        t = QLabel(f"{code} · {a['request_type']}")
        t.setStyleSheet("font-size: 15px; font-weight: 700;")
        col.addWidget(t)
        sub = QLabel(f"Target: {a['target']} · Submitted {services.fmt_datetime(a['created_at'])} by {a['requester']}")
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        col.addWidget(sub)
        head.addLayout(col, 1)
        head.addWidget(Pill(a["status"]), 0, Qt.AlignTop)
        card.add_layout(head)
        card.add(widgets.divider())

        det_title = QLabel("Request Details")
        det_title.setStyleSheet("font-weight: 700; font-size: 12px;")
        card.add(det_title)
        det = QLabel(a["details"])
        det.setWordWrap(True)
        det.setTextInteractionFlags(Qt.TextSelectableByMouse)
        det.setStyleSheet("font-size: 12px; color: #25364D;")
        card.add(det)

        # Verification record
        ver_title = QLabel("Administrator Verification")
        ver_title.setStyleSheet("font-weight: 700; font-size: 12px;")
        card.add(ver_title)
        admins = db.query("SELECT * FROM users WHERE role='Administrator' ORDER BY id")
        init_id = a.get("initiator_admin_id")
        first_id = a.get("first_admin_id")
        second_id = a.get("second_admin_id")
        verified = 0
        if first_id and first_id != init_id:
            verified += 1
        if second_id:
            verified += 1
        card.add_text(f"{verified} of 2 Verified", "muted")
        for adm in admins:
            row = QFrame()
            row.setObjectName("listRow")
            rl = QHBoxLayout(row)
            rl.setContentsMargins(11, 8, 11, 8)
            rl.setSpacing(9)
            rl.addWidget(Avatar(adm["name"], 32))
            cl = QVBoxLayout()
            cl.setSpacing(0)
            nm = QLabel(adm["name"] + (" (You)" if adm["id"] == self.shell.user["id"] else ""))
            nm.setStyleSheet("font-weight: 700; font-size: 12px;")
            cl.addWidget(nm)
            rl.addLayout(cl, 1)
            if adm["id"] == init_id:
                state, tone, detail = "Initiator", "info", f"Initiated · {services.fmt_datetime(a['created_at'])}"
            elif adm["id"] == first_id:
                state, tone, detail = "Approved", "success", f"Approved · {services.fmt_datetime(a.get('first_approved_at') or '')}"
            elif adm["id"] == second_id:
                if a["status"] == "Rejected":
                    state, tone, detail = "Rejected", "danger", f"Rejected · {services.fmt_datetime(a.get('second_approved_at') or '')}"
                else:
                    state, tone, detail = "Approved", "success", f"Approved · {services.fmt_datetime(a.get('second_approved_at') or '')}"
            else:
                state, tone, detail = "Outstanding", "warning", "Approval outstanding"
            right = QVBoxLayout()
            right.setSpacing(1)
            pl = Pill(state, tone, "check_circle" if tone == "success" else ("schedule" if tone == "warning" else None))
            right.addWidget(pl, 0, Qt.AlignRight)
            dl = QLabel(detail)
            dl.setObjectName("mutedSmall")
            dl.setAlignment(Qt.AlignRight)
            right.addWidget(dl)
            rl.addLayout(right)
            card.add(row)

        me = self.shell.user
        if pending:
            if me["role"] != "Administrator":
                card.add_text("Only designated administrators can act on approval requests.")
            else:
                card.add(Banner("You are eligible to approve or reject this request as the Primary Administrator.",
                                "info", closable=False))
            btns = QHBoxLayout()
            btns.setSpacing(8)
            can_act = me["role"] == "Administrator" and me.get("admin_title") == "Primary Administrator"
            approve = widgets.make_button(
                "Approve Request",
                "check_circle", "primary", on_click=lambda: self.approve(a["id"]), icon_color="#FFFFFF")
            approve.setEnabled(can_act)
            reject = widgets.make_button("Reject", "close", "dangerButton", on_click=lambda: self.reject(a["id"]))
            reject.setEnabled(me["role"] == "Administrator")
            btns.addWidget(approve)
            btns.addWidget(reject)
            btns.addStretch()
            card.add_layout(btns)
            if not can_act:
                card.add_text("Approval controls are locked for your account because you are recorded as the initiator "
                              "or an endorsing administrator on this request.")
        else:
            resolved = services.fmt_datetime(a.get("resolved_at") or a.get("second_approved_at") or "")
            card.add(Banner(f"This request was resolved ({a['status']}) on {resolved}. No further action is possible.",
                            "neutral", closable=False))
        self._detail_holder.addWidget(card)

    def approve(self, aid: int):
        appr = get_db().one("SELECT * FROM approvals WHERE id=?", (aid,))
        label = services.approval_code(aid, (appr or {}).get("created_at") or "")
        from ..auth import require_reauth
        token = require_reauth(self.shell, self.shell, f"approval {label}")
        if not token:
            return
        ok, msg = services.approve_request(aid, self.shell.user, session_token=token)
        if not ok:
            QMessageBox.warning(self.shell, "Approval Not Recorded", msg)
            return
        self.selected_aid = aid
        self.shell.refresh_badges()
        self._rebuild()
        self.status_banner.set_message(msg, "success")

    def reject(self, aid: int):
        reason, ok = QInputDialog.getText(self.shell, "Reject Request", "Reason for rejection (optional):")
        if not ok:
            return
        appr = get_db().one("SELECT * FROM approvals WHERE id=?", (aid,))
        label = services.approval_code(aid, (appr or {}).get("created_at") or "")
        from ..auth import require_reauth
        token = require_reauth(self.shell, self.shell, f"rejecting request {label}")
        if not token:
            return
        ok2, msg = services.reject_request(aid, self.shell.user, reason or "", session_token=token)
        if not ok2:
            QMessageBox.warning(self.shell, "Rejection Not Recorded", msg)
            return
        self.selected_aid = aid
        self.shell.refresh_badges()
        self._rebuild()
        self.status_banner.set_message(msg, "warning")


# ==================================================================== Safe Mode
class SafeModePage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        db = get_db()
        self.body.addWidget(page_header(
            "Safe Mode Management",
            "Control temporary peer admission relaxation. The Primary Administrator approves activation and deactivation.",
            [widgets.link_button("Open Approval Centre", lambda: shell.navigate("approvals"))],
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)

        active = services.safe_mode_active()
        pending = db.query(
            "SELECT * FROM approvals WHERE request_type IN ('Safe Mode Activation','Safe Mode Deactivation') "
            "AND status IN ('Pending First Approval') ORDER BY id DESC")
        pending_act = next((p for p in pending if p["request_type"] == "Safe Mode Activation"), None)
        pending_deact = next((p for p in pending if p["request_type"] == "Safe Mode Deactivation"), None)

        top = QHBoxLayout()
        top.setSpacing(16)
        state_card = Card("Current Safe Mode State",
                          right_widget=Pill("Active" if active else "Inactive", "warning" if active else "success",
                                            "warning" if active else "check_circle"))
        state_card.add(widgets.info_row("Admission Policy",
                                        "Relaxed for Compatible Peers (temporary)" if active else "Strict (Approved Only)"))
        state_card.add(widgets.info_row("Active Activation Request",
                                        f"{services.approval_code(pending_act['id'], pending_act['created_at'])} · {pending_act['status']}" if pending_act else "None"))
        state_card.add(widgets.info_row("Active Deactivation Request",
                                        f"{services.approval_code(pending_deact['id'], pending_deact['created_at'])} · {pending_deact['status']}" if pending_deact else "None"))
        state_card.add_text("Safe Mode relaxes normal per-device admission requirements for compatible Bluetooth Desktop "
                            "FileShare peers. It never disables authentication, encryption, Defender inspection, or "
                            "SHA-256 integrity verification.")
        top.addWidget(state_card, 1)

        req_card = Card("Submit New Request")
        if pending_act or pending_deact:
            p = pending_act or pending_deact
            label = "Activation" if p["request_type"] == "Safe Mode Activation" else "Deactivation"
            req_card.add_text(f"A Safe Mode {label.lower()} request ({services.approval_code(p['id'], p['created_at'])}) "
                              "is already pending administrator approval.")
            initiator = db.one("SELECT * FROM users WHERE id=?", (p.get("initiator_admin_id"),)) if p.get("initiator_admin_id") else None
            if initiator and initiator["id"] == shell.user["id"]:
                req_card.add(Banner("You initiated this request. As Primary Administrator, you can review and approve it once.",
                                    "warning", closable=False))
            else:
                req_card.add(Banner(f"{initiator['name'] if initiator else 'An administrator'} initiated this request. "
                                    "Review and act on it in the Approval Centre.", "info", closable=False))
            req_card.add(widgets.make_button("Review in Approval Centre", "gavel", "primary",
                                             on_click=lambda: self._review(p["id"]), icon_color="#FFFFFF"))
        else:
            target_active = not active
            req_card.add_text("Current state is " + ("Active" if active else "Inactive") + ". "
                              + ("Request deactivation to return to strict approved-devices-only admission."
                                 if active else "Request activation to temporarily relax per-device admission for "
                                 "compatible FileShare peers. You will not be able to approve your own request."))
            label = "Request Safe Mode Deactivation" if active else "Request Safe Mode Activation"
            req_card.add(widgets.make_button(label, "safety", "primary", on_click=self._submit_request,
                                             icon_color="#FFFFFF"))
        req_card.add_text("Requests are recorded before execution and take effect after Primary Administrator approval.")
        top.addWidget(req_card, 1)
        self.body.addLayout(top)

        # Security boundaries
        bound = Card("Security Boundaries")
        cols = QHBoxLayout()
        cols.setSpacing(16)
        relax = QVBoxLayout()
        relax.setSpacing(5)
        rh = QHBoxLayout()
        rh.addWidget(theme.icon_label("warning", theme.AMBER, 17))
        rt = QLabel("What Safe Mode Relaxes")
        rt.setStyleSheet("font-weight: 700; font-size: 13px;")
        rh.addWidget(rt, 1)
        relax.addLayout(rh)
        for line in (
            "Per-device admission approval for compatible Bluetooth Desktop FileShare peers within Bluetooth range.",
            "Unknown or newly discovered compatible peers may request a session without a prior per-device admission approval.",
            "Connection attempts are still logged to the audit trail as Safe Mode admission events.",
        ):
            l = QLabel("• " + line)
            l.setObjectName("muted")
            l.setWordWrap(True)
            relax.addWidget(l)
        relax.addStretch()
        cols.addLayout(relax, 1)
        enf = QVBoxLayout()
        enf.setSpacing(5)
        eh = QHBoxLayout()
        eh.addWidget(theme.icon_label("verified_user", theme.GREEN, 17))
        et = QLabel("Always Enforced (Never Disabled)")
        et.setStyleSheet("font-weight: 700; font-size: 13px;")
        eh.addWidget(et, 1)
        enf.addLayout(eh)
        for line in (
            "User authentication on authorized accounts",
            "End-to-end encryption for transfers and messages",
            "Mandatory Microsoft Defender malware inspection",
            "SHA-256 file integrity verification",
            "Audit logging of governance and security events",
        ):
            l = QLabel("✓  " + line)
            l.setStyleSheet(f"color: {theme.GREEN}; font-size: 12px; font-weight: 600;")
            l.setWordWrap(True)
            enf.addWidget(l)
        enf.addStretch()
        cols.addLayout(enf, 1)
        bound.add_layout(cols)
        self.body.addWidget(bound)

        # History
        history = db.query(
            "SELECT * FROM approvals WHERE request_type IN ('Safe Mode Activation','Safe Mode Deactivation') "
            "ORDER BY id DESC LIMIT 12")
        hcard = Card("Safe Mode Approval History", right_widget=widgets.link_button("Open Approval Centre",
                                                                                   lambda: shell.navigate("approvals")))
        if history:
            table = widgets.make_table(
                ["Request ID", "Action", "Initiator", "Second Approver", "Status", "Date"],
                column_widths={0: 120, 1: 185, 2: 120, 3: 140, 4: 190, 5: 140}, stretch_col=4, row_height=42)
            table.setRowCount(len(history))
            for i, h in enumerate(history):
                ini = db.one("SELECT * FROM users WHERE id=?", (h["initiator_admin_id"],)) if h.get("initiator_admin_id") else None
                first = db.one("SELECT * FROM users WHERE id=?", (h["first_admin_id"],)) if h.get("first_admin_id") else None
                second = db.one("SELECT * FROM users WHERE id=?", (h["second_admin_id"],)) if h.get("second_admin_id") else None
                widgets.table_cell(table, i, 0, services.approval_code(h["id"], h["created_at"]), color=theme.BLUE, bold=True)
                widgets.table_cell(table, i, 1, "Safe Mode " + ("Activation" if "Activation" in h["request_type"] else "Deactivation"))
                widgets.table_cell(table, i, 2, ini["name"] if ini else h["requester"])
                other = None
                for cand in (second, first):
                    if cand and (not ini or cand["id"] != ini["id"]):
                        other = cand
                        break
                if other:
                    widgets.table_cell(table, i, 3, other["name"])
                else:
                    widgets.table_cell(table, i, 3, "Outstanding (Pending)" if h["status"] in services.PENDING_STATUSES else "—")
                widgets.table_pill(table, i, 4, "Approved (Verified)" if h["status"] == "Approved" else h["status"])
                widgets.table_cell(table, i, 5, services.fmt_short_time(h["created_at"]))
            table.setMinimumHeight(42 * len(history) + 44)
            table.cellClicked.connect(lambda r, c: self._review(history[r]["id"]) if 0 <= r < len(history) else None)
            hcard.add(table)
        else:
            hcard.add(empty_state("safety", "No Safe Mode history yet",
                                  "Activation and deactivation requests will appear here once submitted."))
        self.body.addWidget(hcard)
        self.body.addStretch()

    def _review(self, aid: int):
        self.shell.navigate("approvals")
        page = self.shell.pages.get("approvals")
        if page is not None:
            page.focus_request(aid)

    def _submit_request(self):
        shell = self.shell
        active = services.safe_mode_active()
        rtype = "Safe Mode Deactivation" if active else "Safe Mode Activation"
        value = "0" if active else "1"
        details = ("Return the network to strict approved-devices-only admission."
                   if active else
                   "Temporarily relax per-device admission requirements for compatible Bluetooth Desktop FileShare peers.")
        aid = _create_admin_request(shell, rtype, "Network Safe Mode", details, {"safe_mode": value})
        if not aid:
            return
        self.shell.refresh_badges()
        self.refresh()
        self.status_banner.set_message(
            f"Request {services.approval_code(aid, now_str())} submitted for Primary Administrator approval. "
            "It needs one decision before "
            f"Safe Mode {'deactivates' if active else 'activates'}.", "success")


# ===================================================================== Audit Logs
class AuditLogsPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.category = "All Events"
        self.severity = "All Severities"
        self.search_text = ""
        self.selected_id: int | None = None
        self._list_holder: QVBoxLayout | None = None
        self._detail_holder: QVBoxLayout | None = None

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        db = get_db()
        sec_btn = widgets.make_button("Security Centre", "shield", "secondary",
                                      on_click=lambda: shell.navigate("security_centre"), icon_color=theme.BLUE)
        self.body.addWidget(page_header(
            "Audit Logs",
            "Immutable ledger of administrative governance, device admissions, and security inspection events.",
            [sec_btn],
        ))
        privacy = QFrame()
        privacy.setObjectName("banner")
        privacy.setProperty("tone", "info")
        pl = QHBoxLayout(privacy)
        pl.setContentsMargins(13, 10, 13, 10)
        pl.setSpacing(9)
        pl.addWidget(theme.icon_label("lock", theme.BLUE, 18), 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        t = QLabel("Private Messaging Excluded from Audit Logs")
        t.setObjectName("bannerHeading")
        col.addWidget(t)
        d = QLabel("Private message contents, conversation histories, and peer chat transcript text are never recorded "
                   "or accessible to administrators.")
        d.setObjectName("bannerText")
        d.setWordWrap(True)
        col.addWidget(d)
        pl.addLayout(col, 1)
        pl.addWidget(Pill("Privacy Policy Active", "success", "lock"), 0, Qt.AlignTop)
        self.body.addWidget(privacy)

        logs = db.query("SELECT * FROM audit_logs WHERE category <> 'Messaging' ORDER BY id DESC")
        gov = sum(1 for l in logs if l["category"] == "Governance")
        devs = sum(1 for l in logs if l["category"] == "Device Admissions")
        sec = sum(1 for l in logs if l["category"] == "Security Actions")
        tiles = QHBoxLayout()
        tiles.setSpacing(14)
        for title, value, note, ic in (
            ("Logged Events", len(logs), "All recorded audit events", "history"),
            ("Governance Actions", gov, "Primary Administrator controlled", "gavel"),
            ("Device Admissions", devs, "Admission, endorsement & revocation", "devices"),
            ("Security & Defender", sec, f"{sum(1 for l in logs if l['category'] == 'Security Actions' and l['severity'] == 'Critical')} critical event(s)", "shield"),
        ):
            tiles.addWidget(widgets.StatTile(title, value, note, ic), 1)
        self.body.addLayout(tiles)

        cats = ["All Events", "Governance", "Device Admissions", "Security Actions", "Transfers",
                "Authentication", "Settings", "System"]
        cat_pills = [(c, f"{c} ({len(logs) if c == 'All Events' else sum(1 for l in logs if l['category'] == c)})") for c in cats]
        tabs = widgets.FilterTabs(cat_pills, self.category)
        tabs.changed.connect(self._set_category)
        self.tabs = tabs
        self.body.addWidget(tabs)

        controls = QHBoxLayout()
        controls.setSpacing(8)
        self.search = widgets.SearchBox("Search action, detail, actor or event ID…")
        if self.search_text:
            self.search.blockSignals(True)
            self.search.setText(self.search_text)
            self.search.blockSignals(False)
        self.search.textChanged.connect(self._set_search)
        controls.addWidget(self.search, 1)
        self.sev_combo = QComboBox()
        self.sev_combo.addItems(["All Severities", "Critical", "Warning", "Success", "Info"])
        self.sev_combo.setCurrentText(self.severity)
        self.sev_combo.setMinimumWidth(160)
        self.sev_combo.currentTextChanged.connect(self._set_severity)
        controls.addWidget(self.sev_combo)
        self.body.addLayout(controls)

        self._list_holder = QVBoxLayout()
        self.body.addLayout(self._list_holder)
        self._detail_holder = QVBoxLayout()
        self.body.addLayout(self._detail_holder)
        self.body.addStretch()
        self._rebuild()

    def _set_category(self, key: str):
        self.category = key
        self._rebuild()

    def _set_severity(self, text: str):
        self.severity = text
        self._rebuild()

    def _set_search(self, text: str):
        self.search_text = text.strip().lower()
        self._rebuild()

    def _filtered(self) -> list[dict]:
        db = get_db()
        logs = db.query("SELECT * FROM audit_logs WHERE category <> 'Messaging' ORDER BY id DESC")
        out = []
        for l in logs:
            if self.category != "All Events" and l["category"] != self.category:
                continue
            if self.severity != "All Severities" and (l["severity"] or "Info") != self.severity:
                continue
            if self.search_text:
                code = services.audit_code(l["id"]).lower()
                hay = f"{l['action']} {l['detail']} {l['actor']} {l['category']} {code}".lower()
                if self.search_text not in hay:
                    continue
            out.append(l)
        return out

    def _rebuild(self):
        if self._list_holder is None:
            return
        widgets.clear_layout(self._list_holder)
        logs = self._filtered()
        total = len(logs)
        if self.selected_id is not None and not any(l["id"] == self.selected_id for l in logs):
            self.selected_id = None
        if self.selected_id is None and logs:
            self.selected_id = logs[0]["id"]
        card = Card("Recorded Events", f"Showing {total} recorded event(s). Select an event to inspect its full record.")
        if not logs:
            card.add(empty_state("search", "No matching audit events",
                                 "Adjust your category tab, severity filter, or search query."))
        else:
            table = widgets.make_table(["Event ID", "Event", "Actor", "Severity", "Timestamp", "Inspect"],
                                       column_widths={0: 105, 1: 230, 2: 180, 3: 92, 4: 112, 5: 80},
                                       stretch_col=1, row_height=44)
            table.setRowCount(len(logs))
            for i, l in enumerate(logs):
                widgets.table_cell(table, i, 0, services.audit_code(l["id"]), color=theme.BLUE, bold=True)
                widgets.table_cell(table, i, 1, l["action"], bold=True, tooltip=l["detail"])
                widgets.table_cell(table, i, 2, l["actor"])
                sev = l["severity"] or "Info"
                tone = {"Critical": "danger", "Warning": "warning", "Success": "success"}.get(sev, "info")
                widgets.table_pill(table, i, 3, sev, tone)
                widgets.table_cell(table, i, 4, services.fmt_short_time(l["created_at"]))
                widgets.table_widget_cell(table, i, 5, widgets.link_button(
                    "Details", lambda _=False, lid=l["id"]: self.select_log(lid)))
                table.setRowHeight(i, 44)
            table.setMinimumHeight(44 * min(len(logs), 10) + 44)
            table.cellClicked.connect(lambda r, c: self.select_log(logs[r]["id"]) if 0 <= r < len(logs) else None)
            card.add(table)
        self._list_holder.addWidget(card)
        self._rebuild_detail(logs)

    def select_log(self, lid: int):
        self.selected_id = lid
        self._rebuild()

    def _rebuild_detail(self, logs: list[dict]):
        if self._detail_holder is None:
            return
        widgets.clear_layout(self._detail_holder)
        if self.selected_id is None:
            return
        l = get_db().one("SELECT * FROM audit_logs WHERE id=?", (self.selected_id,))
        if not l:
            return
        card = Card("Event Record", right_widget=Pill(l["severity"] or "Info",
                                                      {"Critical": "danger", "Warning": "warning", "Success": "success"}.get(l["severity"], "info")))
        head = QHBoxLayout()
        code = QLabel(services.audit_code(l["id"]))
        code.setStyleSheet(f"font-size: 15px; font-weight: 700; color: {theme.BLUE};")
        head.addWidget(code)
        t = QLabel(" · " + l["action"])
        t.setStyleSheet("font-size: 15px; font-weight: 700;")
        t.setWordWrap(True)
        head.addWidget(t, 1)
        card.add_layout(head)
        card.add(widgets.divider())
        grid = QHBoxLayout()
        grid.setSpacing(16)
        left = QVBoxLayout()
        left.setSpacing(3)
        for label, value in (
            ("Timestamp", services.fmt_datetime(l["created_at"])),
            ("Category", l["category"]),
            ("Actor", l["actor"]),
            ("Severity", l["severity"] or "Info"),
        ):
            left.addWidget(widgets.info_row(label, value))
        grid.addLayout(left, 1)
        right = QVBoxLayout()
        right.setSpacing(3)
        right.addWidget(widgets.info_row("Privacy Scope", "Private messages excluded from all audit records"))
        right.addWidget(widgets.info_row("Record Integrity", "Append-only local audit ledger"))
        right.addWidget(widgets.info_row("Retention", "Stored in local SQLite database"))
        grid.addLayout(right, 1)
        card.add_layout(grid)
        st = QLabel("Event Summary")
        st.setStyleSheet("font-weight: 700; font-size: 12px;")
        card.add(st)
        detail = QLabel(l["detail"] or l["action"])
        detail.setWordWrap(True)
        detail.setTextInteractionFlags(Qt.TextSelectableByMouse)
        detail.setStyleSheet("font-size: 12px; color: #25364D;")
        card.add(detail)
        priv = QFrame()
        priv.setObjectName("banner")
        priv.setProperty("tone", "info")
        pl = QHBoxLayout(priv)
        pl.setContentsMargins(10, 8, 10, 8)
        pl.setSpacing(8)
        pl.addWidget(theme.icon_label("visibility_off", theme.BLUE, 16))
        pt = QLabel("Private messages are excluded from all audit records.")
        pt.setObjectName("bannerText")
        pt.setWordWrap(True)
        pl.addWidget(pt, 1)
        card.add(priv)
        self._detail_holder.addWidget(card)


# ================================================================ Admin Profile
class AdminProfilePage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        me = db_user = get_db().one("SELECT * FROM users WHERE id=?", (shell.user["id"],))
        if not me:
            return
        db = get_db()
        lock_btn = widgets.make_button("Lock Session", "lock", "secondary", on_click=self.lock_session,
                                       icon_color=theme.BLUE)
        self.body.addWidget(page_header(
            "Administrator Profile",
            "View your Primary Administrator credentials and hardware-bound workstation identity.",
            [lock_btn],
        ))
        cols = QHBoxLayout()
        cols.setSpacing(16)
        left = QVBoxLayout()
        left.setSpacing(16)
        right = QVBoxLayout()
        right.setSpacing(16)

        is_primary = me.get("admin_title") == "Primary Administrator"
        dev = db.one("SELECT * FROM devices WHERE user_id=? ORDER BY id LIMIT 1", (me["id"],))
        if not dev:
            dev = services.ensure_device_for_user(me)

        # Profile card
        prof = Card("Primary Administrator Account")
        head = QHBoxLayout()
        head.setSpacing(14)
        head.addWidget(Avatar(me["name"], 62, dark=True))
        col = QVBoxLayout()
        col.setSpacing(2)
        nm = QLabel(me["name"])
        nm.setStyleSheet("font-size: 19px; font-weight: 700;")
        col.addWidget(nm)
        em = QLabel(me["email"])
        em.setObjectName("muted")
        col.addWidget(em)
        pills = QHBoxLayout()
        pills.setSpacing(6)
        pills.addWidget(Pill(me.get("admin_title") or "Administrator", "info", "admin"))
        pills.addWidget(Pill("Active", "success", "check_circle"))
        pills.addWidget(Pill(services.user_code(me["id"]), "neutral"))
        pills.addStretch()
        col.addLayout(pills)
        col.addSpacing(4)
        col.addWidget(widgets.info_row("Governance Position", "Primary Administrator" if is_primary else "Administrator"))
        col.addWidget(widgets.info_row("Member Since", services.fmt_datetime(me["created_at"])))
        col.addWidget(widgets.info_row("Approval Policy", "Primary Administrator control", theme.GREEN))
        head.addLayout(col, 1)
        prof.add_layout(head)
        left.addWidget(prof)

        # Single-administrator governance
        pair = Card("Approval Control", "One active Primary Administrator reviews and resolves each request.")
        pending_n = services.pending_approval_count()
        pair.add(Banner("The active Primary Administrator is the sole approver for privileged changes.",
                        "info", closable=False))
        pair.add_text(f"{pending_n} request(s) awaiting administrator action")
        pair.add(widgets.make_button("Open Approval Centre", "gavel", "primary",
                                     on_click=lambda: shell.navigate("approvals"), icon_color="#FFFFFF"))
        left.addWidget(pair)
        left.addStretch()

        # Workstation card
        ws = Card("Bound Administrator Workstation")
        defender = security.defender_status()
        fp_src = f"{me['email']}|{me.get('computer_name') or ''}|{dev.get('device_id') if dev else ''}|{me['created_at']}"
        fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest().upper()
        fp_pretty = ":".join(fp[i:i + 2] for i in range(0, 32, 2))
        ws.add(widgets.info_row("Trust", "Trusted & Authorized" if (dev and dev.get("authorized")) else "Not Authorized",
                                theme.GREEN if (dev and dev.get("authorized")) else theme.AMBER))
        ws.add(widgets.info_row("Computer Name", dev["name"] if dev else (me.get("computer_name") or "—")))
        ws.add(widgets.info_row("Bluetooth Device ID", dev.get("device_id") or "—"))
        ws.add(widgets.info_row("Bluetooth Address", dev.get("address") or "—"))
        ws.add(widgets.info_row("Operating System", f"{platform.system()} {platform.release()} ({platform.version()})"))
        ws.add(widgets.info_row("Endpoint Protection",
                                "Microsoft Defender Active" if defender["available"] else "Unavailable — " + (defender.get("reason") or ""),
                                theme.GREEN if defender["available"] else theme.AMBER))
        ws.add(widgets.info_row("Identity Fingerprint (SHA-256)", fp_pretty + "…"))
        def verify_fp():
            QMessageBox.information(
                shell, "Local Identity Fingerprint",
                "This fingerprint is a SHA-256 digest of your account email, bound workstation name, device ID and "
                "account creation time. It identifies this local profile for display purposes; it is not an external "
                "certificate.\n\nFull digest:\n" + fp)
        ws.add(widgets.make_button("Verify Fingerprint", "verified_user", "secondary", on_click=verify_fp,
                                   icon_color=theme.BLUE))
        right.addWidget(ws)

        # Recent signed actions
        recent = db.query(
            "SELECT * FROM audit_logs WHERE actor LIKE ? ORDER BY id DESC LIMIT 6",
            (f"%{me['name']}%",))
        act = Card("Recent Administrator Actions",
                   "Private message contents are excluded from all administrator activity logs.",
                   right_widget=widgets.link_button("View All Logs", lambda: shell.navigate("audit")))
        if recent:
            for l in recent:
                row = QFrame()
                row.setObjectName("listRow")
                rl = QHBoxLayout(row)
                rl.setContentsMargins(11, 8, 11, 8)
                rl.setSpacing(9)
                rl.addWidget(theme.icon_label("gavel" if l["category"] == "Governance" else "history", theme.BLUE, 16), 0, Qt.AlignTop)
                cl = QVBoxLayout()
                cl.setSpacing(1)
                t = QLabel(l["action"])
                t.setStyleSheet("font-weight: 700; font-size: 12px;")
                t.setWordWrap(True)
                cl.addWidget(t)
                d = QLabel(f"{l['actor']} · {services.fmt_short_time(l['created_at'])}")
                d.setObjectName("mutedSmall")
                d.setWordWrap(True)
                cl.addWidget(d)
                rl.addLayout(cl, 1)
                code = QLabel(services.audit_code(l["id"]))
                code.setStyleSheet(f"color: {theme.BLUE}; font-size: 11px; font-weight: 700;")
                rl.addWidget(code, 0, Qt.AlignTop)
                act.add(row)
        else:
            act.add(empty_state("history", "No recorded administrator actions yet"))
        priv = QFrame()
        priv.setObjectName("banner")
        priv.setProperty("tone", "info")
        pl = QHBoxLayout(priv)
        pl.setContentsMargins(10, 8, 10, 8)
        pl.setSpacing(8)
        pl.addWidget(theme.icon_label("visibility_off", theme.BLUE, 16))
        pt = QLabel("Private user messages are excluded from administrator activity logs.")
        pt.setObjectName("bannerText")
        pt.setWordWrap(True)
        pl.addWidget(pt, 1)
        act.add(priv)
        right.addWidget(act)
        right.addStretch()

        cols.addLayout(left, 1)
        cols.addLayout(right, 1)
        self.body.addLayout(cols)
        self.body.addStretch()

    def lock_session(self):
        reply = QMessageBox.question(self, "Lock Session", "Lock the current session and return to the login screen?",
                                     QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if reply == QMessageBox.Yes:
            self.shell.logout()
