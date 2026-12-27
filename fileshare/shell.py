"""Main application window: authentication flow, sidebar shell, top bar and navigation."""
from __future__ import annotations

import time
import webbrowser

from PySide6.QtCore import QEvent, Qt, QTimer
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (
    QApplication, QDialog, QFrame, QHBoxLayout, QLabel, QMainWindow, QMessageBox, QSizePolicy,
    QStackedWidget, QVBoxLayout, QWidget,
)

from . import __version__, auth_service, services, theme, widgets
from .auth import LoginPage, RegisterPage
from .bluetooth import BTService
from .db import get_db
from .pages.admin import AdminProfilePage, AdminUsersPage, ApprovalCentrePage, AuditLogsPage, SafeModePage
from .pages.contacts import ContactsPage, NetworkDevicesPage
from .pages.dashboard import AdminDashboardPage, DashboardPage
from .pages.files import FilesPage
from .pages.help import HelpPage
from .pages.messages import MessagesPage
from .pages.notifications import NotificationsPage
from .pages.security_center import SecurityPage
from .pages.settings import SettingsPage
from .pages.transfers import TransfersPage
from .widgets import Avatar, Pill

NAV_ITEMS = {
    "Regular User": [
        ("dashboard", "Dashboard", "dashboard"),
        ("files", "Files", "folder"),
        ("messages", "Messages", "chat"),
        ("transfers", "Transfers", "swap"),
        ("contacts", "Contacts", "contacts"),
        ("devices", "Devices", "devices"),
        ("security", "Security", "shield"),
        ("notifications", "Notifications", "bell"),
        ("settings", "Settings", "settings"),
        ("help", "Help & Support", "help"),
    ],
    "Administrator": [
        ("admin_dashboard", "Administrator Dashboard", "dashboard"),
        ("messages", "Messages", "chat"),
        ("users", "User Management", "group"),
        ("devices_admin", "Network & Devices", "devices"),
        ("approvals", "Approval Centre", "gavel"),
        ("safe_mode", "Safe Mode Management", "safety"),
        ("security_centre", "Security Centre", "shield"),
        ("audit", "Audit Logs", "history"),
        ("notifications", "Notifications", "bell"),
        ("admin_profile", "Administrator Profile", "account"),
        ("settings", "Settings", "settings"),
        ("help", "Help & Support", "help"),
    ],
}

PAGE_FACTORIES = {
    "dashboard": DashboardPage,
    "files": FilesPage,
    "messages": MessagesPage,
    "transfers": TransfersPage,
    "contacts": ContactsPage,
    "devices": ContactsPage,
    "security": SecurityPage,
    "security_centre": SecurityPage,
    "notifications": NotificationsPage,
    "settings": SettingsPage,
    "help": HelpPage,
    "admin_dashboard": AdminDashboardPage,
    "users": AdminUsersPage,
    "devices_admin": NetworkDevicesPage,
    "approvals": ApprovalCentrePage,
    "safe_mode": SafeModePage,
    "audit": AuditLogsPage,
    "admin_profile": AdminProfilePage,
}


class NavButton(QFrame):
    def __init__(self, key: str, label: str, icon_name: str, on_click, parent=None):
        super().__init__(parent)
        self.key = key
        self.icon_name = icon_name
        self._on_click = on_click
        self.setObjectName("navButton")
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedHeight(38)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 0, 10, 0)
        lay.setSpacing(9)
        self._icon = QLabel()
        self._icon.setFixedSize(18, 18)
        self._icon.setPixmap(theme.icon_pixmap(icon_name, "#93A7C1", 17))
        self._icon.setStyleSheet("background: transparent;")
        lay.addWidget(self._icon)
        self._label = QLabel(label)
        self._label.setObjectName("navLabel")
        self._label.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        lay.addWidget(self._label, 1)
        self._badge = QLabel("")
        self._badge.setObjectName("navBadge")
        self._badge.hide()
        lay.addWidget(self._badge)
        self._active = False

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self._on_click(self.key)
        super().mousePressEvent(event)

    def set_active(self, active: bool):
        self._active = active
        self.setProperty("active", "true" if active else "false")
        widgets.repolish(self)
        self._icon.setPixmap(theme.icon_pixmap(self.icon_name, "#FFFFFF" if active else "#93A7C1", 17))

    def set_badge(self, count: int):
        if count and count > 0:
            self._badge.setText(str(count) if count < 100 else "99+")
            self._badge.show()
        else:
            self._badge.hide()


class IncomingOfferDialog(QDialog):
    def __init__(self, shell: "MainWindow", offer: dict):
        super().__init__(shell)
        self.shell = shell
        self.offer = offer
        self.answered = False
        self.setWindowTitle("Incoming File Request")
        self.setModal(False)
        self.setMinimumWidth(480)
        self.setAttribute(Qt.WA_DeleteOnClose, True)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 20, 22, 18)
        outer.setSpacing(12)

        head = QHBoxLayout()
        head.setSpacing(12)
        icon = QLabel()
        icon.setFixedSize(46, 46)
        icon.setAlignment(Qt.AlignCenter)
        icon.setPixmap(theme.icon_pixmap("download", "#FFFFFF", 23))
        icon.setStyleSheet(f"background: {theme.BLUE}; border-radius: 23px;")
        head.addWidget(icon)
        col = QVBoxLayout()
        col.setSpacing(2)
        t = QLabel("Incoming File Request")
        t.setStyleSheet("font-size: 17px; font-weight: 700;")
        col.addWidget(t)
        sub = QLabel("A trusted Bluetooth contact wants to send you a file. Accepting starts the direct transfer.")
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        col.addWidget(sub)
        head.addLayout(col, 1)
        outer.addLayout(head)

        box = QFrame()
        box.setObjectName("subCard")
        bl = QVBoxLayout(box)
        bl.setContentsMargins(14, 11, 14, 11)
        bl.setSpacing(3)
        bl.addWidget(widgets.info_row("File Name", offer.get("filename", ""), theme.TEXT))
        bl.addWidget(widgets.info_row("File Size", services.fmt_size(offer.get("size", 0))))
        bl.addWidget(widgets.info_row("Sender", offer.get("sender_name") or "Remote user"))
        bl.addWidget(widgets.info_row("From Computer", offer.get("sender_device") or "Remote computer"))
        sha = offer.get("sha256") or ""
        bl.addWidget(widgets.info_row("Expected SHA-256", (sha[:32] + "…") if sha else "Not provided"))
        if offer.get("note"):
            bl.addWidget(widgets.info_row("Message", offer["note"]))
        outer.addWidget(box)

        caution = widgets.Banner(
            "Only accept files you expect. Every accepted file is verified against its SHA-256 checksum and inspected "
            "by Microsoft Defender before it is saved to Downloads. Threats are quarantined.",
            "info", closable=False)
        outer.addWidget(caution)

        btns = QHBoxLayout()
        btns.setSpacing(8)
        btns.addStretch()
        reject = widgets.make_button("Reject", "close", "dangerButton", on_click=lambda: self._answer(False))
        accept = widgets.make_button("Accept File", "download", "primary", on_click=lambda: self._answer(True),
                                     icon_color="#FFFFFF")
        accept.setMinimumHeight(38)
        btns.addWidget(reject)
        btns.addWidget(accept)
        outer.addLayout(btns)

    def _answer(self, accepted: bool):
        if self.answered:
            return
        self.answered = True
        self.shell.bt.respond_offer(self.offer["offer_key"], accepted)
        if accepted:
            self.shell.show_status(
                f"Accepted “{self.offer['filename']}” from {self.offer.get('sender_name') or 'contact'}. "
                "Receiving over Bluetooth, then verifying SHA-256 and running Microsoft Defender inspection…", "info")
        else:
            self.shell.show_status(
                f"Rejected incoming file “{self.offer['filename']}” from {self.offer.get('sender_name') or 'contact'}.",
                "warning")
        self.accept()

    def closeEvent(self, event):
        if not self.answered:
            self.answered = True
            self.shell.bt.respond_offer(self.offer["offer_key"], False)
        super().closeEvent(event)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Bluetooth Desktop FileShare")
        self.resize(1440, 900)
        self.setMinimumSize(1180, 760)

        self.user: dict | None = None
        self.session_token: str | None = None
        self._last_activity = time.time()
        self._session_checking = False
        self.pages: dict[str, QWidget] = {}
        self.nav_buttons: dict[str, NavButton] = {}
        self.current_key: str | None = None
        self._offer_dialogs: list[IncomingOfferDialog] = []
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.timeout.connect(self._debounced_refresh)
        self._pending_refresh_keys: set[str] = set()

        self.bt = BTService(self)
        self.bt.availability_changed.connect(self._on_availability)
        self.bt.incoming_offer.connect(self._on_incoming_offer)
        self.bt.transfer_updated.connect(self._on_transfer_updated)
        self.bt.message_updated.connect(self._on_message_updated)
        self.bt.device_updated.connect(self._on_device_updated)
        self.bt.ping_result.connect(self._on_ping_result)
        self.bt.discovery_finished.connect(self._on_discovery_finished)
        self.bt.notification_added.connect(self.refresh_badges)
        self.bt.incoming_file.connect(self._on_incoming_file)

        self.root = QStackedWidget()
        self.setCentralWidget(self.root)

        self.login_page = LoginPage()
        self.register_page = RegisterPage()
        self.login_page.login_success.connect(self.enter_workspace)
        self.login_page.show_register.connect(self.show_register)
        self.register_page.show_login.connect(self.show_login)
        self.root.addWidget(self.login_page)
        self.root.addWidget(self.register_page)

        self.workspace: QWidget | None = None
        self.root.setCurrentWidget(self.login_page)

        # Backend session validation + per-user inactivity lock.
        self._session_timer = QTimer(self)
        self._session_timer.setInterval(15000)
        self._session_timer.timeout.connect(self._check_session)
        self._session_timer.start()
        app = QApplication.instance()
        if app is not None:
            app.installEventFilter(self)

    def eventFilter(self, obj, event):
        if self.user is not None and event.type() in (
                QEvent.MouseButtonPress, QEvent.KeyPress, QEvent.Wheel, QEvent.MouseMove):
            self._last_activity = time.time()
        return super().eventFilter(obj, event)

    def _idle_limit_seconds(self) -> float:
        try:
            minutes = int(services.user_setting(self.user["id"], "inactivity_lock", "15"))
        except Exception:
            minutes = 15
        if minutes <= 0:
            minutes = 15
        return float(minutes * 60)

    def _check_session(self) -> None:
        if self.user is None or not self.session_token or self._session_checking:
            return
        self._session_checking = True
        try:
            if time.time() - self._last_activity >= self._idle_limit_seconds():
                self.end_session("Session locked after inactivity. Please sign in again.")
                return
            if not auth_service.validate_session(self.session_token, touch=True):
                self.end_session("Your session expired or was revoked. Please sign in again.")
        finally:
            self._session_checking = False

    # ------------------------------------------------------------ auth flow
    def show_register(self):
        self.register_page.refresh()
        self.root.setCurrentWidget(self.register_page)

    def show_login(self):
        self.login_page.refresh_remembered()
        self.root.setCurrentWidget(self.login_page)

    def enter_workspace(self, payload: dict):
        # ``payload`` is {"user": {...}, "session_token": "..."} from the login page.
        user = payload.get("user") if isinstance(payload, dict) and "user" in payload else payload
        token = payload.get("session_token") if isinstance(payload, dict) else None
        if not user or not token or not auth_service.validate_session(token, touch=False):
            self.login_page.show_notice("Sign-in could not be completed. Please try again.")
            self.root.setCurrentWidget(self.login_page)
            return
        self.session_token = token
        self._last_activity = time.time()
        self.login_page.error_banner.hide()
        self.user = get_db().one("SELECT * FROM users WHERE id=?", (user["id"],)) or dict(user)
        try:
            services.ensure_device_for_user(self.user)
        except Exception:
            pass
        if self.workspace is not None:
            self.root.removeWidget(self.workspace)
            self.workspace.deleteLater()
            self.workspace = None
        self.pages = {}
        self.nav_buttons = {}
        self.current_key = None
        self._build_workspace()

        if self.bt.current_user is not None:
            self.bt.stop()
        self.bt.current_user = dict(self.user)
        self.bt.start(self.user)
        self._update_status_pills(False, "Starting Bluetooth transport…")

        first = "admin_dashboard" if self.user["role"] == "Administrator" else "dashboard"
        self.navigate(first)
        self.refresh_badges()

    def logout(self):
        reply = QMessageBox.question(
            self, "Logout", "Sign out of Bluetooth Desktop FileShare on this workstation?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if reply != QMessageBox.Yes:
            return
        self.end_session()

    def end_session(self, reason: str = ""):
        """Tear down the workspace, revoke the session and return to the login screen."""
        if self.user is None and not self.session_token:
            return
        token = self.session_token
        user = self.user
        self.session_token = None
        try:
            if token:
                auth_service.logout(token, user)
        except Exception:
            pass
        for dlg in list(self._offer_dialogs):
            try:
                dlg.close()
            except Exception:
                pass
        self._offer_dialogs.clear()
        self.bt.stop()
        self.bt.current_user = None
        self.user = None
        if self.workspace is not None:
            self.root.removeWidget(self.workspace)
            self.workspace.deleteLater()
            self.workspace = None
        self.pages = {}
        self.nav_buttons = {}
        self.current_key = None
        self.login_page.refresh_remembered()
        self.root.setCurrentWidget(self.login_page)
        if reason:
            self.login_page.show_notice(reason)
        else:
            self.login_page.error_banner.hide()
        self.setWindowTitle("Bluetooth Desktop FileShare — Login")

    # ------------------------------------------------------- workspace build
    def _build_workspace(self):
        user = self.user
        is_admin = user["role"] == "Administrator"
        self.workspace = QWidget()
        root = QHBoxLayout(self.workspace)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ------------------------------------------------------------ sidebar
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(252)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(14, 16, 14, 14)
        side.setSpacing(4)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        logo = QLabel()
        logo.setFixedSize(36, 36)
        logo.setAlignment(Qt.AlignCenter)
        logo.setPixmap(theme.icon_pixmap("bluetooth", "#FFFFFF", 20))
        logo.setStyleSheet(f"background: {theme.BLUE}; border-radius: 9px;")
        brand_row.addWidget(logo)
        bcol = QVBoxLayout()
        bcol.setSpacing(0)
        bl = QLabel("FileShare")
        bl.setObjectName("sideBrand")
        bcol.addWidget(bl)
        bs = QLabel("Bluetooth Desktop")
        bs.setObjectName("sideBrandSub")
        bcol.addWidget(bs)
        brand_row.addLayout(bcol, 1)
        side.addLayout(brand_row)
        side.addSpacing(8)

        role_pill = Pill(user.get("admin_title") or user["role"],
                         "purple" if is_admin else "info",
                         "admin" if is_admin else "account")
        side.addWidget(role_pill, 0, Qt.AlignLeft)
        side.addSpacing(8)

        heading = QLabel("NAVIGATION")
        heading.setObjectName("navHeading")
        side.addWidget(heading)
        side.addSpacing(2)

        for key, label, icon_name in NAV_ITEMS[user["role"]]:
            btn = NavButton(key, label, icon_name, self.navigate)
            self.nav_buttons[key] = btn
            side.addWidget(btn)
        side.addStretch()

        # User card at bottom
        user_row = QFrame()
        user_row.setStyleSheet("QFrame { background: #0C1B31; border: 1px solid #1D3350; border-radius: 10px; }")
        ul = QHBoxLayout(user_row)
        ul.setContentsMargins(9, 8, 9, 8)
        ul.setSpacing(8)
        ul.addWidget(Avatar(user["name"], 32, dark=True))
        ucol = QVBoxLayout()
        ucol.setSpacing(0)
        un = QLabel(user["name"])
        un.setStyleSheet("color: white; font-weight: 600; font-size: 12px; background: transparent; border: 0;")
        ucol.addWidget(un)
        ur = QLabel(user.get("admin_title") or user["role"])
        ur.setStyleSheet("color: #8FA3BC; font-size: 10px; background: transparent; border: 0;")
        ucol.addWidget(ur)
        ul.addLayout(ucol, 1)
        side.addWidget(user_row)
        side.addSpacing(4)

        logout_btn = NavButton("logout", "Logout", "logout", lambda _k: self.logout())
        side.addWidget(logout_btn)
        root.addWidget(sidebar)

        # --------------------------------------------------- right main column
        main_col = QWidget()
        ml = QVBoxLayout(main_col)
        ml.setContentsMargins(0, 0, 0, 0)
        ml.setSpacing(0)

        # Top bar
        topbar = QFrame()
        topbar.setObjectName("topbar")
        topbar.setFixedHeight(58)
        tl = QHBoxLayout(topbar)
        tl.setContentsMargins(22, 0, 20, 0)
        tl.setSpacing(10)
        title = QLabel("Bluetooth Desktop FileShare")
        title.setObjectName("topBrand")
        tl.addWidget(title)
        tl.addStretch()

        self.bt_pill = Pill("Bluetooth: Starting…", "neutral", "bluetooth")
        self.net_pill = Pill("Private Network: Starting…", "neutral", "network")
        self.bt_pill.setToolTip("Bluetooth RFCOMM transport status for this workstation")
        self.net_pill.setToolTip("Private network transport status (no cloud service)")
        tl.addWidget(self.bt_pill)
        tl.addWidget(self.net_pill)
        tl.addSpacing(4)

        bell_wrap = QWidget()
        bl = QHBoxLayout(bell_wrap)
        bl.setContentsMargins(0, 0, 0, 0)
        self.bell_btn = widgets.icon_button("bell", "Notifications & Alerts", lambda: self.navigate("notifications"),
                                            color="#334155", size=20, button_size=34)
        bl.addWidget(self.bell_btn)
        self.bell_badge = QLabel("0")
        self.bell_badge.setObjectName("bellBadge")
        self.bell_badge.setFixedHeight(16)
        self.bell_badge.move(22, 2)
        self.bell_badge.setParent(self.bell_btn)
        self.bell_badge.raise_()
        bl.addWidget(self.bell_badge)
        tl.addWidget(bell_wrap)
        tl.addSpacing(4)

        prof_btn = QPushButtonProfile(user, lambda: self.navigate("admin_profile" if is_admin else "settings"))
        tl.addWidget(prof_btn)
        ml.addWidget(topbar)

        # Safe mode warning bar
        self.safe_bar = QFrame()
        self.safe_bar.setObjectName("warningBar")
        sbl = QHBoxLayout(self.safe_bar)
        sbl.setContentsMargins(22, 7, 22, 7)
        sbl.setSpacing(8)
        sbl.addWidget(theme.icon_label("warning", theme.AMBER, 17))
        safe_txt = QLabel("SAFE MODE ACTIVE — Enhanced inspection posture: files that cannot be fully inspected are "
                          "quarantined instead of released. Device authorization, authentication, encryption, "
                          "SHA-256 verification and Defender inspection remain enforced.")
        safe_txt.setWordWrap(True)
        sbl.addWidget(safe_txt, 1)
        if is_admin:
            sbl.addWidget(widgets.link_button("Manage Safe Mode", lambda: self.navigate("safe_mode")))
        self.safe_bar.setVisible(False)
        ml.addWidget(self.safe_bar)

        # Page stack container
        content_wrap = QWidget()
        cl = QVBoxLayout(content_wrap)
        cl.setContentsMargins(24, 20, 24, 18)
        cl.setSpacing(0)
        self.stack = QStackedWidget()
        cl.addWidget(self.stack)
        ml.addWidget(content_wrap, 1)
        root.addWidget(main_col, 1)

        self.root.addWidget(self.workspace)
        self.root.setCurrentWidget(self.workspace)
        self._update_safe_bar()

    def _update_status_pills(self, available: bool, reason: str = ""):
        if not hasattr(self, "bt_pill") or self.bt_pill is None:
            return
        if available:
            self.bt_pill.set_status("Bluetooth: Active", "success", "bluetooth")
            self.net_pill.set_status("Private Network: Connected", "success", "network")
        else:
            self.bt_pill.set_status("Bluetooth: Unavailable", "warning", "bluetooth")
            self.net_pill.set_status("Private Network: Local Only", "neutral", "network")
        self.bt_pill.setToolTip(reason or "Bluetooth RFCOMM transport status for this workstation")
        self.net_pill.setToolTip(reason or "Direct peer-to-peer transport — no cloud service is used")

    def _update_safe_bar(self):
        if self.workspace is not None and hasattr(self, "safe_bar"):
            self.safe_bar.setVisible(services.safe_mode_active())

    # ------------------------------------------------------------- navigation
    def navigate(self, key: str):
        alias = {
            "Administrator": {"devices": "devices_admin", "security": "security_centre",
                              "contacts": "devices_admin"},
            "Regular User": {"security_centre": "security", "devices_admin": "devices"},
        }.get(self.user["role"], {})
        key = alias.get(key, key)
        role_keys = [k for k, _l, _i in NAV_ITEMS[self.user["role"]]]
        if key not in role_keys or key not in PAGE_FACTORIES:
            return
        if key not in self.pages:
            factory = PAGE_FACTORIES.get(key)
            if factory is None:
                return
            page = factory(self)
            self.pages[key] = page
            self.stack.addWidget(page)
        page = self.pages[key]
        self.stack.setCurrentWidget(page)
        self.current_key = key
        for k, btn in self.nav_buttons.items():
            btn.set_active(k == key)
        if hasattr(page, "refresh"):
            try:
                page.refresh()
            except Exception as exc:  # keep the shell usable if a page fails to refresh
                import traceback
                traceback.print_exc()
                QMessageBox.warning(self, "Page Error", f"This page could not be refreshed:\n{exc}")
        self.refresh_badges()

    def refresh_current(self):
        if self.current_key and self.current_key in self.pages:
            self.pages[self.current_key].refresh()
        self.refresh_badges()

    def refresh_badges(self):
        if self.user is None:
            return
        uid = self.user["id"]
        try:
            unread_msg = services.unread_messages(uid)
            unread_notif = services.unread_notifications(uid)
            pending = services.pending_approval_count() if self.user["role"] == "Administrator" else 0
        except Exception:
            return
        for key in ("messages", "devices", "security"):
            if key in self.nav_buttons:
                self.nav_buttons[key].set_badge(unread_msg if key == "messages" else 0)
        if "notifications" in self.nav_buttons:
            self.nav_buttons["notifications"].set_badge(unread_notif)
        if "approvals" in self.nav_buttons:
            self.nav_buttons["approvals"].set_badge(pending)
        if hasattr(self, "bell_badge") and self.bell_badge is not None:
            if unread_notif > 0:
                self.bell_badge.setText(str(unread_notif) if unread_notif < 100 else "99+")
                self.bell_badge.adjustSize()
                self.bell_badge.show()
            else:
                self.bell_badge.hide()
        self._update_safe_bar()

    def show_status(self, message: str, tone: str = "info"):
        """Show a status message in the current page's banner when available."""
        page = self.pages.get(self.current_key) if self.current_key else None
        if page is not None and hasattr(page, "status_banner"):
            try:
                page.status_banner.set_message(message, tone)
                return
            except RuntimeError:
                pass

    def open_transfer(self, tid: int):
        self.navigate("transfers")
        page = self.pages.get("transfers")
        if page is not None and hasattr(page, "open_detail"):
            page.open_detail(tid)

    # ------------------------------------------------------- Bluetooth events
    def _on_availability(self, ok: bool, reason: str):
        self._update_status_pills(ok, reason)
        if self.user is not None:
            self.show_status(
                "Bluetooth transport is active and listening for peer connections." if ok
                else f"Bluetooth transport unavailable: {reason}",
                "success" if ok else "warning",
            )
            if ok:
                self.bt.retry_queued_messages(self.user["id"])

    def _on_incoming_offer(self, offer: dict):
        if self.user is None:
            self.bt.respond_offer(offer.get("offer_key", ""), False)
            return
        dlg = IncomingOfferDialog(self, offer)
        self._offer_dialogs.append(dlg)
        dlg.finished.connect(lambda _r, d=dlg: self._offer_dialogs.remove(d) if d in self._offer_dialogs else None)
        dlg.show()
        dlg.raise_()
        dlg.activateWindow()
        try:
            self.show_status(
                f"Incoming file request from {offer.get('sender_name') or 'a contact'} ({offer.get('filename')}). "
                "Accept or reject it in the dialog.", "info")
        except Exception:
            pass

    def _schedule_refresh(self, key: str):
        if self.current_key == key:
            self._pending_refresh_keys.add(key)
            if not self._refresh_timer.isActive():
                self._refresh_timer.start(350)

    def _debounced_refresh(self):
        keys = list(self._pending_refresh_keys)
        self._pending_refresh_keys.clear()
        if self.current_key in keys and self.current_key in self.pages:
            page = self.pages[self.current_key]
            try:
                page.refresh()
            except RuntimeError:
                pass

    def _on_transfer_updated(self, tid: int):
        if self.current_key in ("transfers", "dashboard", "admin_dashboard"):
            self._schedule_refresh(self.current_key)
        if self.current_key in ("files",):
            page = self.pages.get("files")
            if page is not None and not getattr(page, "selected_items", None):
                # Also don't rebuild files page while a status banner with details is showing.
                pass

    def _on_message_updated(self, mid: int):
        self.refresh_badges()
        if self.current_key == "messages":
            page = self.pages.get("messages")
            if page is not None and hasattr(page, "_build_list"):
                try:
                    draft = page.message_edit.text() if hasattr(page, "message_edit") else ""
                    page._build_list()
                    if not draft.strip():
                        page._build_thread()
                except RuntimeError:
                    pass

    def _on_device_updated(self, did: int):
        if self.user is not None and self.bt.available:
            # A device was just confirmed online (ping, connection, etc.):
            # retry any messages queued for online contacts.
            self.bt.retry_queued_messages(self.user["id"])
        if self.current_key in ("contacts", "devices", "devices_admin", "dashboard", "admin_dashboard"):
            self._schedule_refresh(self.current_key)

    def _on_ping_result(self, did: int, ok: bool, message: str):
        self.show_status(message, "success" if ok else "warning")
        if self.current_key in ("contacts", "devices", "devices_admin"):
            self._schedule_refresh(self.current_key)

    def _on_discovery_finished(self, found: list):
        page = self.pages.get(self.current_key) if self.current_key else None
        if page is not None and hasattr(page, "show_discovered"):
            try:
                page.show_discovered(found)
            except RuntimeError:
                pass

    def _on_incoming_file(self, tid: int):
        if self.current_key in ("transfers", "security", "security_centre", "dashboard", "admin_dashboard"):
            self._schedule_refresh(self.current_key)
        self.refresh_badges()


class QPushButtonProfile(QFrame):
    """Compact top-bar profile control."""

    def __init__(self, user: dict, on_click):
        super().__init__()
        self.setCursor(Qt.PointingHandCursor)
        self.setStyleSheet("QFrame { background: transparent; border-radius: 8px; } QFrame:hover { background: #F1F6FD; }")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(6, 3, 8, 3)
        lay.setSpacing(7)
        lay.addWidget(Avatar(user["name"], 30))
        col = QVBoxLayout()
        col.setSpacing(0)
        n = QLabel(user["name"])
        n.setObjectName("topUserName")
        col.addWidget(n)
        r = QLabel(user.get("admin_title") or user["role"])
        r.setObjectName("topUserRole")
        col.addWidget(r)
        lay.addLayout(col)
        self._on_click = on_click

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self._on_click()
        super().mousePressEvent(event)
