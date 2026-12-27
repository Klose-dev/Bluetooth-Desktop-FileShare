"""Application settings with local persistence and admin-managed policy review."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMessageBox, QVBoxLayout, QWidget,
)

from .. import services, theme, widgets
from ..config import STAGING_DIR
from ..db import get_db
from ..widgets import Banner, Card, Pill, ScrollablePage, page_header


def _check(label: str, key: str, uid: int) -> tuple[QWidget, QCheckBox]:
    cb = QCheckBox(label)
    cb.setChecked(services.user_setting(uid, key) == "1")
    wrap = QWidget()
    lay = QVBoxLayout(wrap)
    lay.setContentsMargins(0, 2, 0, 2)
    lay.addWidget(cb)
    return wrap, cb


def _combo(label: str, key: str, uid: int, options: list[tuple[str, str]]) -> tuple[QWidget, QComboBox]:
    box = QComboBox()
    for value, text in options:
        box.addItem(text, value)
    current = services.user_setting(uid, key, "")
    idx = box.findData(current)
    if idx < 0 and current:
        idx = box.findText(current)
    if idx >= 0:
        box.setCurrentIndex(idx)
    wrap = QWidget()
    lay = QVBoxLayout(wrap)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(4)
    l = QLabel(label)
    l.setObjectName("fieldLabel")
    lay.addWidget(l)
    lay.addWidget(box)
    return wrap, box


class ChangePasswordDialog(QDialog):
    def __init__(self, shell, parent=None):
        super().__init__(parent or shell)
        self.shell = shell
        self.setWindowTitle("Change Password")
        self.setMinimumWidth(400)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 18)
        lay.setSpacing(10)
        title = QLabel("Change Account Password")
        title.setStyleSheet("font-size: 16px; font-weight: 700;")
        lay.addWidget(title)
        sub = QLabel("Passwords are stored only as salted Argon2id hashes on this computer. Choose at least 10 "
                     "characters with upper and lower case letters, a number and a symbol.")
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        lay.addWidget(sub)
        self.current = QLineEdit()
        self.current.setEchoMode(QLineEdit.Password)
        self.current.setPlaceholderText("Current password")
        self.new = QLineEdit()
        self.new.setEchoMode(QLineEdit.Password)
        self.new.setPlaceholderText("New password (at least 10 characters)")
        self.confirm = QLineEdit()
        self.confirm.setEchoMode(QLineEdit.Password)
        self.confirm.setPlaceholderText("Confirm new password")
        self.confirm.returnPressed.connect(self.submit)
        for w in (self.current, self.new, self.confirm):
            lay.addWidget(w)
        self.error = QLabel("")
        self.error.setObjectName("fieldError")
        self.error.setWordWrap(True)
        self.error.hide()
        lay.addWidget(self.error)
        btns = QHBoxLayout()
        btns.addStretch()
        btns.addWidget(widgets.make_button("Cancel", None, "secondary", on_click=self.reject))
        btns.addWidget(widgets.make_button("Update Password", "lock", "primary", on_click=self.submit,
                                           icon_color="#FFFFFF"))
        lay.addLayout(btns)

    def submit(self):
        cur, new, conf = self.current.text(), self.new.text(), self.confirm.text()
        if not cur or not new or not conf:
            self._error("Fill in all three password fields.")
            return
        if new != conf:
            self._error("The new password and confirmation do not match.")
            return
        ok, msg = services.change_password(
            self.shell.user["id"], cur, new, session_token=getattr(self.shell, "session_token", None))
        if not ok:
            self._error(msg)
            return
        QMessageBox.information(self, "Password Updated", msg)
        self.accept()

    def _error(self, text: str):
        self.error.setText(text)
        self.error.show()


class SettingsPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.folder_edit: QLineEdit | None = None

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        uid = shell.user["id"]
        save_btn = widgets.make_button("Save Preferences", "save", "primary", on_click=self.save,
                                       icon_color="#FFFFFF")
        self.body.addWidget(page_header(
            "Settings",
            "Configure your personal application preferences and review administrator-managed network policies.",
            [save_btn],
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)
        self.save_btn = save_btn
        self._uid = uid

        # 1. General
        general = Card("1. General Settings")
        row = QHBoxLayout()
        row.setSpacing(14)
        w, self.theme_box = _combo("Application Theme", "theme", uid, [
            ("light_navy", "Light Workspace + Navy Sidebar (Default)"),
            ("high_contrast", "High-Contrast Light (layout contrast)"),
        ])
        row.addWidget(w, 1)
        w, self.lang_box = _combo("Language", "language", uid, [
            ("en_US", "English (United States)"), ("en_GB", "English (United Kingdom)"),
            ("fr_FR", "Français (France)"), ("de_DE", "Deutsch (Deutschland)"),
        ])
        row.addWidget(w, 1)
        w, self.inactivity_box = _combo("Inactivity Lock", "inactivity_lock", uid, [
            ("5", "5 minutes"), ("15", "15 minutes"), ("30", "30 minutes"), ("60", "60 minutes"),
        ])
        row.addWidget(w, 1)
        general.add_layout(row)
        w, self.launch_cb = _check("Launch automatically at Windows sign-in (preference stored locally)", "launch_at_signin", uid)
        general.add(w)
        general.add_text("Theme and language are stored as local preferences. The default light workspace + navy sidebar "
                         "style is part of the product design; preference values are saved with your profile.")
        self.body.addWidget(general)

        # 2. Notifications
        notif = Card("2. Notification Preferences")
        for key, label in (
            ("notify_file_requests", "Incoming File Requests — alert when a contact wants to send a file"),
            ("notify_transfer_completion", "Transfer Completion — notify after SHA-256 integrity and Defender inspection finish"),
            ("notify_new_messages", "New Messages — show desktop alert when an encrypted message arrives"),
            ("notify_disconnection", "Bluetooth Disconnection — alert when a transfer pauses due to lost Bluetooth signal"),
        ):
            w, cb = _check(label, key, uid)
            setattr(self, f"_{key}", cb)
            notif.add(w)
        locked = QWidget()
        ll = QHBoxLayout(locked)
        ll.setContentsMargins(0, 4, 0, 2)
        ll.addWidget(QCheckBox("Security Alerts — critical malware and quarantine alerts"))
        ll.itemAt(0).widget().setChecked(True)
        ll.itemAt(0).widget().setEnabled(False)
        ll.addWidget(Pill("Always On", "info", "lock"))
        ll.addStretch()
        notif.add(locked)
        self.body.addWidget(notif)

        # 3. Privacy
        privacy = Card("3. Privacy Settings")
        pw_row = QWidget()
        pl = QHBoxLayout(pw_row)
        pl.setContentsMargins(0, 2, 0, 2)
        col = QVBoxLayout()
        col.setSpacing(1)
        t = QLabel("Password Management")
        t.setStyleSheet("font-weight: 600; font-size: 12px;")
        col.addWidget(t)
        sub = QLabel("Salted PBKDF2 password hash stored locally · Change password when needed")
        sub.setObjectName("mutedSmall")
        col.addWidget(sub)
        pl.addLayout(col, 1)
        pl.addWidget(widgets.make_button("Change Password", "lock", "softPrimary", on_click=self.change_password,
                                         icon_color=theme.BLUE))
        privacy.add(pw_row)
        w, self.lock_sleep_cb = _check("Session Lock on Sleep — require re-authentication when Windows wakes (preference)", "lock_on_sleep", uid)
        privacy.add(w)
        w, self.hide_preview_cb = _check("Hide Private Message Previews — keep message text hidden in desktop notification banners", "hide_message_previews", uid)
        privacy.add(w)
        privacy.add_text("Private message contents are never written to audit logs, regardless of this preference.")
        self.body.addWidget(privacy)

        # 4. Bluetooth
        bt = Card("4. Bluetooth Settings")
        w, self.bt_online_cb = _check("Bluetooth Availability — allow authorized network contacts to see when this computer is online", "bluetooth_online", uid)
        bt.add(w)
        w, self.bt_discovery_cb = _check("Authorized Discovery Only — ignore unapproved nearby Bluetooth beacons during normal operation", "authorized_discovery_only", uid)
        bt.add(w)
        w, self.confirm_cb = _check("Confirm Incoming Connections — ask before accepting a new RFCOMM session with a trusted peer", "confirm_incoming", uid)
        bt.add(w)
        mode = "RFCOMM channel 15" if shell.bt.mode == "rfcomm" else "TCP loopback test transport"
        state = "available" if shell.bt.available else "unavailable — " + (shell.bt.availability_reason or "not started")
        bt.add(widgets.info_row("Current Transport", f"{mode} · {state}"))
        self.body.addWidget(bt)

        # 5. File Transfers
        ft = Card("5. File Transfer Settings")
        folder_row = QWidget()
        fl = QHBoxLayout(folder_row)
        fl.setContentsMargins(0, 0, 0, 0)
        fl.setSpacing(8)
        fcol = QVBoxLayout()
        fcol.setSpacing(4)
        flab = QLabel("Default Download Folder")
        flab.setObjectName("fieldLabel")
        fcol.addWidget(flab)
        self.folder_edit = QLineEdit(services.user_setting(uid, "download_folder", str(Path.home() / "Downloads")))
        fcol.addWidget(self.folder_edit)
        fl.addLayout(fcol, 1)
        fl.addWidget(widgets.make_button("Browse Folder", "folder_open", "secondary", on_click=self.browse_folder,
                                         icon_color=theme.BLUE), 0, Qt.AlignBottom)
        ft.add(folder_row)
        w, self.conflict_box = _combo("File Naming Conflict Behaviour", "conflict_behavior", uid, [
            ("keep_both", "Keep both files (append number, e.g. Report (1).pdf)"),
            ("prompt", "Prompt me before saving (falls back to keep both)"),
        ])
        ft.add(w)
        ft.add_text("Duplicate filenames are never silently overwritten. Incoming files that conflict receive a numbered suffix.")
        self.body.addWidget(ft)

        # 6. Security Policies
        sec = Card("6. Security Policies", "Managed by the Primary Administrator. Ordinary users cannot disable mandatory inspections.",
                   right_widget=Pill("Administrator Managed", "purple", "lock"))
        sec.add(widgets.info_row("Mandatory Recipient-Side Defender Inspection",
                                 "Cannot be disabled — all incoming files must be inspected before release"))
        sec.add(widgets.info_row("SHA-256 Integrity Verification",
                                 "Enforced before inspection · change requires administrator approval"))
        sec.add(widgets.info_row("Private Message Audit Exclusion", "Enforced — message contents are never logged"))
        open_btn = widgets.make_button(
            "Open Safe Mode Management" if shell.user.get("role") == "Administrator" else "View Safe Mode Status",
            "safety", "secondary",
            on_click=lambda: shell.navigate("safe_mode" if shell.user.get("role") == "Administrator" else "security"),
            icon_color=theme.BLUE)
        sec.add(open_btn)
        self.body.addWidget(sec)

        # 7. Advanced
        adv = Card("7. Advanced Settings")
        adv.add(widgets.info_row("Local Transfer Cache", f"Temporary staging folder: {STAGING_DIR}"))
        cache_row = QWidget()
        cl = QHBoxLayout(cache_row)
        cl.setContentsMargins(0, 2, 0, 2)
        ccol = QVBoxLayout()
        ccol.setSpacing(1)
        ct = QLabel("Clear Temporary Staging Data")
        ct.setStyleSheet("font-weight: 600; font-size: 12px;")
        ccol.addWidget(ct)
        csub = QLabel("Remove leftover temporary files from cancelled or finished transfers. Active transfers are skipped.")
        csub.setObjectName("mutedSmall")
        csub.setWordWrap(True)
        ccol.addWidget(csub)
        cl.addLayout(ccol, 1)
        cl.addWidget(widgets.make_button("Clear Cache", "delete", "secondary", on_click=self.clear_cache,
                                         icon_color=theme.BLUE))
        adv.add(cache_row)
        adv.add_text("Network Safe Mode and device admission policy require Primary Administrator approval and cannot be "
                     "changed from personal settings.")
        self.body.addWidget(adv)
        self.body.addStretch()

    # ------------------------------------------------------------- actions
    def browse_folder(self):
        start = self.folder_edit.text().strip() if self.folder_edit else str(Path.home() / "Downloads")
        folder = QFileDialog.getExistingDirectory(self, "Choose default download folder", start)
        if folder and self.folder_edit:
            self.folder_edit.setText(folder)

    def change_password(self):
        dlg = ChangePasswordDialog(self.shell, self)
        dlg.exec()

    def save(self):
        uid = self._uid
        folder = self.folder_edit.text().strip() if self.folder_edit else ""
        if not folder:
            self.status_banner.set_message("Enter a download folder path before saving.", "warning")
            return
        try:
            Path(folder).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self.status_banner.set_message(f"The download folder could not be created: {exc}", "danger")
            return
        values = {
            "theme": self.theme_box.currentData(),
            "language": self.lang_box.currentData(),
            "inactivity_lock": self.inactivity_box.currentData(),
            "launch_at_signin": "1" if self.launch_cb.isChecked() else "0",
            "notify_file_requests": "1" if self._notify_file_requests.isChecked() else "0",
            "notify_transfer_completion": "1" if self._notify_transfer_completion.isChecked() else "0",
            "notify_new_messages": "1" if self._notify_new_messages.isChecked() else "0",
            "notify_disconnection": "1" if self._notify_disconnection.isChecked() else "0",
            "lock_on_sleep": "1" if self.lock_sleep_cb.isChecked() else "0",
            "hide_message_previews": "1" if self.hide_preview_cb.isChecked() else "0",
            "bluetooth_online": "1" if self.bt_online_cb.isChecked() else "0",
            "authorized_discovery_only": "1" if self.bt_discovery_cb.isChecked() else "0",
            "confirm_incoming": "1" if self.confirm_cb.isChecked() else "0",
            "download_folder": folder,
            "conflict_behavior": self.conflict_box.currentData(),
        }
        for k, v in values.items():
            services.set_user_setting(uid, k, v)
        services.audit(self.shell.user["email"], "Preferences saved",
                       "Personal preferences updated on this workstation.", "Settings", "Info")
        self.status_banner.set_message(
            f"Your personal preferences have been saved locally on {services.local_device_name()}.", "success")

    def clear_cache(self):
        db = get_db()
        active = db.query(
            "SELECT source_path FROM transfers WHERE status IN "
            "('Connecting','Waiting for Acceptance','Transferring','Paused','Queued')")
        active_paths = {Path(r["source_path"]).resolve() for r in active if r.get("source_path")}
        removed = 0
        freed = 0
        skipped = 0
        try:
            for p in STAGING_DIR.iterdir():
                if not p.is_file():
                    continue
                if p.resolve() in active_paths:
                    skipped += 1
                    continue
                try:
                    size = p.stat().st_size
                    p.unlink()
                    removed += 1
                    freed += size
                except OSError:
                    skipped += 1
        except OSError:
            pass
        msg = f"Cleared {removed} temporary file(s) and freed {services.fmt_size(freed)}."
        if skipped:
            msg += f" {skipped} file(s) were kept because they belong to active transfers."
        services.audit(self.shell.user["email"], "Transfer cache cleared",
                       f"{removed} temporary file(s) removed ({services.fmt_size(freed)}).", "Settings", "Info")
        QMessageBox.information(self, "Local Transfer Cache", msg)
        self.status_banner.set_message(msg, "success")
