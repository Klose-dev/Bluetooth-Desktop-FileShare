"""Dark-navy login and registration screens."""
from __future__ import annotations

import io

from PySide6.QtCore import QSettings, Qt, Signal
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QPlainTextEdit, QPushButton, QScrollArea, QSizePolicy, QVBoxLayout, QWidget,
)

from . import __version__, auth_service, security, services, theme, widgets
from .config import computer_name
from .db import get_db


def _auth_logo(size: int = 64) -> QLabel:
    lbl = QLabel()
    lbl.setFixedSize(size, size)
    lbl.setAlignment(Qt.AlignCenter)
    lbl.setPixmap(theme.icon_pixmap("laptop", "#FFFFFF", int(size * 0.48)))
    lbl.setStyleSheet(
        f"background: #0D2238; border: 1px solid #2C4868; border-radius: {size // 4}px;"
    )
    return lbl


def _brand_header(title: str, subtitle: str) -> QVBoxLayout:
    col = QVBoxLayout()
    col.setSpacing(6)
    col.addWidget(_auth_logo(), 0, Qt.AlignHCenter)
    brand = QLabel(title)
    brand.setObjectName("authBrand")
    brand.setAlignment(Qt.AlignCenter)
    col.addWidget(brand)
    sub = QLabel(subtitle)
    sub.setObjectName("authSub")
    sub.setAlignment(Qt.AlignCenter)
    col.addWidget(sub)
    return col


_DIALOG_QSS = """
QDialog { background: #0E2138; }
QLabel { color: #DCE8F7; background: transparent; }
QLabel#dlgTitle { font-size: 17px; font-weight: 700; color: #FFFFFF; }
QLabel#dlgMuted { color: #9FB4CD; font-size: 12px; }
QLabel#dlgError { color: #FF9C9C; font-size: 12px; }
QLabel#dlgSecret { color: #FFFFFF; font-family: Consolas, monospace; font-size: 14px;
                  background: #16304D; border: 1px solid #2C4868; border-radius: 6px; padding: 8px; }
QLineEdit { background: #F4F8FD; color: #0F172A; border: 1px solid #C7D7EA; border-radius: 8px;
            padding: 9px 10px; font-size: 14px; }
QLineEdit:focus { border: 1px solid #2F80D1; }
QPlainTextEdit { background: #0B1A2E; color: #E8F2FF; border: 1px solid #2C4868; border-radius: 8px;
                 font-family: Consolas, monospace; font-size: 13px; padding: 8px; }
QCheckBox { color: #DCE8F7; background: transparent; }
"""


def _qr_pixmap(data: str, size: int = 176) -> QPixmap:
    import qrcode
    img = qrcode.make(data)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    pix = QPixmap()
    pix.loadFromData(buf.getvalue(), "PNG")
    return pix.scaled(size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)


def _dark_button(text: str, primary: bool = True) -> QPushButton:
    btn = QPushButton(text)
    btn.setCursor(Qt.PointingHandCursor)
    btn.setMinimumHeight(38)
    if primary:
        btn.setStyleSheet(
            "QPushButton { background: #2F80D1; color: white; border: 0; border-radius: 8px; "
            "font-weight: 600; padding: 8px 16px; } QPushButton:hover { background: #276FBA; } "
            "QPushButton:disabled { background: #27415F; color: #8EA5BF; }")
    else:
        btn.setStyleSheet(
            "QPushButton { background: transparent; color: #B9D8FA; border: 1px solid #2C4868; "
            "border-radius: 8px; padding: 8px 16px; } QPushButton:hover { background: #16304D; }")
    return btn


class MfaCodeDialog(QDialog):
    """Second-factor prompt shown after a correct password (TOTP or recovery code)."""

    def __init__(self, parent, challenge_id: str, user: dict | None = None):
        super().__init__(parent)
        self.challenge_id = challenge_id
        self.result_data: dict | None = None
        self.setWindowTitle("Two-Factor Verification")
        self.setModal(True)
        self.setMinimumWidth(420)
        self.setStyleSheet(_DIALOG_QSS)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(10)
        title = QLabel("Two-factor verification")
        title.setObjectName("dlgTitle")
        lay.addWidget(title)
        who = (user or {}).get("name") or "your account"
        sub = QLabel(f"Enter the 6-digit code from the authenticator app enrolled for {who}, or one of your "
                     "single-use recovery codes. Codes are checked only by the local backend.")
        sub.setObjectName("dlgMuted")
        sub.setWordWrap(True)
        lay.addWidget(sub)
        self.code_edit = QLineEdit()
        self.code_edit.setPlaceholderText("6-digit code or recovery code")
        self.code_edit.setMaxLength(32)
        lay.addWidget(self.code_edit)
        self.error = QLabel("")
        self.error.setObjectName("dlgError")
        self.error.setWordWrap(True)
        self.error.hide()
        lay.addWidget(self.error)
        btns = QHBoxLayout()
        btns.addStretch()
        cancel = _dark_button("Cancel", primary=False)
        cancel.clicked.connect(self.reject)
        verify = _dark_button("Verify")
        verify.clicked.connect(self._verify)
        btns.addWidget(cancel)
        btns.addWidget(verify)
        lay.addLayout(btns)
        self.code_edit.returnPressed.connect(self._verify)

    def _verify(self):
        self.error.hide()
        code = self.code_edit.text().strip()
        if not code:
            self.error.setText("Enter the code from your authenticator or a recovery code.")
            self.error.show()
            return
        result = auth_service.verify_mfa(self.challenge_id, code, db=get_db())
        if result.get("status") != "ok":
            self.code_edit.clear()
            self.error.setText(result.get("message") or "Verification failed.")
            self.error.show()
            return
        self.result_data = result
        self.accept()


class EnrollmentDialog(QDialog):
    """Mandatory authenticator enrolment for administrators (QR + recovery codes)."""

    def __init__(self, parent, pending: dict):
        super().__init__(parent)
        self.pending = pending
        self.result_data: dict | None = None
        self._codes: list[str] = []
        self.setWindowTitle("Enroll Multi-Factor Authentication")
        self.setModal(True)
        self.setMinimumWidth(470)
        self.setStyleSheet(_DIALOG_QSS)
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(24, 22, 24, 20)
        self.lay.setSpacing(10)
        self._build_setup()

    def _build_setup(self):
        widgets.clear_layout(self.lay)
        title = QLabel("Multi-factor authentication is required")
        title.setObjectName("dlgTitle")
        self.lay.addWidget(title)
        sub = QLabel("The Primary Administrator must enroll an authenticator app before the session is issued. "
                     "Scan the QR code or enter the setup key in your authenticator app, then enter the 6-digit code it shows.")
        sub.setObjectName("dlgMuted")
        sub.setWordWrap(True)
        self.lay.addWidget(sub)
        qr = QLabel()
        qr.setAlignment(Qt.AlignCenter)
        qr.setPixmap(_qr_pixmap(self.pending.get("otpauth_uri", "")))
        self.lay.addWidget(qr, 0, Qt.AlignHCenter)
        secret_caption = QLabel("Setup key (manual entry)")
        secret_caption.setObjectName("dlgMuted")
        self.lay.addWidget(secret_caption)
        secret = QLabel(self.pending.get("secret", ""))
        secret.setObjectName("dlgSecret")
        secret.setTextInteractionFlags(Qt.TextSelectableByMouse)
        secret.setAlignment(Qt.AlignCenter)
        self.lay.addWidget(secret)
        self.code_edit = QLineEdit()
        self.code_edit.setPlaceholderText("6-digit code from your authenticator app")
        self.code_edit.setMaxLength(8)
        self.lay.addWidget(self.code_edit)
        self.error = QLabel("")
        self.error.setObjectName("dlgError")
        self.error.setWordWrap(True)
        self.error.hide()
        self.lay.addWidget(self.error)
        btns = QHBoxLayout()
        btns.addStretch()
        cancel = _dark_button("Cancel", primary=False)
        cancel.clicked.connect(self.reject)
        verify = _dark_button("Verify & Enable")
        verify.clicked.connect(self._confirm)
        btns.addWidget(cancel)
        btns.addWidget(verify)
        self.lay.addLayout(btns)
        self.code_edit.returnPressed.connect(self._confirm)

    def _confirm(self):
        self.error.hide()
        code = self.code_edit.text().strip()
        if not code:
            self.error.setText("Enter the 6-digit code shown by your authenticator app.")
            self.error.show()
            return
        result = auth_service.complete_enrollment(self.pending.get("setup_token", ""), code, db=get_db())
        if result.get("status") != "ok":
            self.code_edit.clear()
            self.error.setText(result.get("message") or "Could not enable multi-factor authentication.")
            self.error.show()
            return
        self.result_data = result
        self._codes = list(result.get("recovery_codes") or [])
        self._build_codes()

    def _build_codes(self):
        widgets.clear_layout(self.lay)
        title = QLabel("Save your recovery codes")
        title.setObjectName("dlgTitle")
        self.lay.addWidget(title)
        sub = QLabel("These single-use recovery codes are shown only once. Store them offline and separately from "
                     "your password. Each code can be used one time if your authenticator is unavailable.")
        sub.setObjectName("dlgMuted")
        sub.setWordWrap(True)
        self.lay.addWidget(sub)
        box = QPlainTextEdit("\n".join(self._codes))
        box.setReadOnly(True)
        box.setFixedHeight(168)
        self.lay.addWidget(box)
        self.saved_cb = QCheckBox("I have saved these recovery codes somewhere safe.")
        self.saved_cb.stateChanged.connect(lambda _s: self.continue_btn.setEnabled(self.saved_cb.isChecked()))
        self.lay.addWidget(self.saved_cb)
        row = QHBoxLayout()
        row.addStretch()
        self.continue_btn = _dark_button("Continue to Workspace")
        self.continue_btn.setEnabled(False)
        self.continue_btn.clicked.connect(self.accept)
        row.addWidget(self.continue_btn)
        self.lay.addLayout(row)


def require_reauth(shell, parent, purpose: str = "this sensitive administrator action") -> str | None:
    """Prompt for a fresh authenticator code and return the elevated session token, or None."""
    token = getattr(shell, "session_token", None)
    user = getattr(shell, "user", None)
    if not token or not user:
        QMessageBox.warning(parent, "Session Required", "Please sign in again before continuing.")
        return None
    dialog = ReauthDialog(parent, purpose)
    if dialog.exec() != QDialog.Accepted:
        return None
    code = dialog.code()
    ok, message = auth_service.reauthenticate(token, code, db=get_db())
    if not ok:
        QMessageBox.warning(parent, "Re-authentication Failed", message)
        return None
    return token


class ReauthDialog(QDialog):
    """Fresh re-authentication prompt before an approval or governance action."""

    def __init__(self, parent, purpose: str):
        super().__init__(parent)
        self.setWindowTitle("Confirm Administrator Identity")
        self.setModal(True)
        self.setMinimumWidth(420)
        self.setStyleSheet(_DIALOG_QSS)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(10)
        title = QLabel("Re-authenticate to continue")
        title.setObjectName("dlgTitle")
        lay.addWidget(title)
        sub = QLabel(f"Signing approval for {purpose} requires a fresh code from your enrolled authenticator app "
                     "(or a single-use recovery code). The backend verifies this alongside your session.")
        sub.setObjectName("dlgMuted")
        sub.setWordWrap(True)
        lay.addWidget(sub)
        self.code_edit = QLineEdit()
        self.code_edit.setPlaceholderText("6-digit code or recovery code")
        self.code_edit.setMaxLength(32)
        lay.addWidget(self.code_edit)
        btns = QHBoxLayout()
        btns.addStretch()
        cancel = _dark_button("Cancel", primary=False)
        cancel.clicked.connect(self.reject)
        confirm = _dark_button("Confirm")
        confirm.clicked.connect(self.accept)
        btns.addWidget(cancel)
        btns.addWidget(confirm)
        lay.addLayout(btns)
        self.code_edit.returnPressed.connect(self.accept)

    def code(self) -> str:
        return self.code_edit.text().strip()


def _auth_field(label_text: str, line_edit: QLineEdit) -> tuple[QWidget, QLabel]:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(5)
    lbl = QLabel(label_text)
    lbl.setObjectName("authLabel")
    lay.addWidget(lbl)
    lay.addWidget(line_edit)
    err = QLabel("")
    err.setObjectName("authError")
    err.setWordWrap(True)
    err.hide()
    lay.addWidget(err)
    return w, err


class LoginPage(QWidget):
    login_success = Signal(dict)
    show_register = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("authRoot")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.settings = QSettings("FileShare", "BluetoothDesktopFileShare")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 18, 24, 14)
        outer.setSpacing(0)
        outer.addStretch(1)

        column = QVBoxLayout()
        column.setSpacing(16)
        column.setAlignment(Qt.AlignHCenter)
        column.addLayout(_brand_header("Bluetooth Desktop FileShare", "Secure Access to Your Private Network."))

        card = QFrame()
        card.setObjectName("authCard")
        card.setFixedWidth(420)
        form = QVBoxLayout(card)
        form.setContentsMargins(30, 26, 30, 24)
        form.setSpacing(11)

        self.error_banner = widgets.Banner("", "danger", closable=True)
        form.addWidget(self.error_banner)

        self.email_edit = QLineEdit()
        self.email_edit.setPlaceholderText("name@workstation.local")
        self.email_edit.setClearButtonEnabled(False)
        self.email_wrap, self.email_error = _auth_field("Username or Email", self.email_edit)
        form.addWidget(self.email_wrap)

        self.password_edit = QLineEdit()
        self.password_edit.setPlaceholderText("Enter your password")
        self.password_edit.setEchoMode(QLineEdit.Password)
        self.eye_action = self.password_edit.addAction(theme.icon("visibility", "#8FA6C0", 18), QLineEdit.TrailingPosition)
        self.eye_action.triggered.connect(self.toggle_password)
        self.password_wrap, self.password_error = _auth_field("Password", self.password_edit)
        form.addWidget(self.password_wrap)

        options = QHBoxLayout()
        options.setContentsMargins(0, 0, 0, 2)
        self.remember_cb = QCheckBox("Remember Me")
        options.addWidget(self.remember_cb)
        options.addStretch()
        forgot = widgets.link_button("Forgot Password?", self.forgot_password)
        options.addWidget(forgot)
        form.addLayout(options)

        self.login_btn = widgets.make_button("Login", kind="primary", on_click=self.submit)
        self.login_btn.setMinimumHeight(42)
        self.login_btn.setCursor(Qt.PointingHandCursor)
        form.addWidget(self.login_btn)

        divider = QFrame()
        divider.setObjectName("authDivider")
        divider.setFixedHeight(1)
        form.addSpacing(2)
        form.addWidget(divider)
        form.addSpacing(2)

        bottom = QHBoxLayout()
        bottom.setSpacing(6)
        bottom.addStretch()
        new_here = QLabel("New to this workstation?")
        new_here.setObjectName("authMuted")
        bottom.addWidget(new_here)
        create = widgets.link_button("Create Account", lambda: self.show_register.emit())
        bottom.addWidget(create)
        bottom.addStretch()
        form.addLayout(bottom)

        hint = QLabel("First run accounts: admin@fileshare.local · Admin123!   |   john.doe@fileshare.local · User1234!")
        hint.setObjectName("authHint")
        hint.setAlignment(Qt.AlignCenter)
        hint.setWordWrap(True)
        form.addWidget(hint)

        column.addWidget(card, 0, Qt.AlignHCenter)
        outer.addLayout(column)
        outer.addStretch(1)

        footer = QLabel(f"Bluetooth Desktop FileShare  ·  Version {__version__}")
        footer.setObjectName("authFooter")
        footer.setAlignment(Qt.AlignCenter)
        outer.addWidget(footer)

        self.email_edit.returnPressed.connect(self.submit)
        self.password_edit.returnPressed.connect(self.submit)
        self.email_edit.textChanged.connect(lambda _: self._clear_field(self.email_edit, self.email_error))
        self.password_edit.textChanged.connect(lambda _: self._clear_field(self.password_edit, self.password_error))
        self.refresh_remembered()

    def refresh_remembered(self) -> None:
        email = str(self.settings.value("remembered_email", "") or "")
        if email:
            self.email_edit.setText(email)
            self.remember_cb.setChecked(True)
            self.password_edit.setFocus()
        else:
            self.password_edit.clear()

    def toggle_password(self) -> None:
        if self.password_edit.echoMode() == QLineEdit.Password:
            self.password_edit.setEchoMode(QLineEdit.Normal)
            self.eye_action.setIcon(theme.icon("visibility_off", "#8FA6C0", 18))
        else:
            self.password_edit.setEchoMode(QLineEdit.Password)
            self.eye_action.setIcon(theme.icon("visibility", "#8FA6C0", 18))

    def _clear_field(self, edit: QLineEdit, err: QLabel):
        edit.setProperty("invalid", False)
        widgets.repolish(edit)
        err.setText("")
        err.hide()

    def _set_field_error(self, edit: QLineEdit, err: QLabel, message: str):
        edit.setProperty("invalid", True)
        widgets.repolish(edit)
        err.setText(message)
        err.show()

    def submit(self) -> None:
        self.error_banner.hide()
        self._clear_field(self.email_edit, self.email_error)
        self._clear_field(self.password_edit, self.password_error)
        ident = self.email_edit.text().strip()
        password = self.password_edit.text()
        ok = True
        if not ident:
            self._set_field_error(self.email_edit, self.email_error, "Please enter your username or email address.")
            ok = False
        if not password:
            self._set_field_error(self.password_edit, self.password_error, "Please enter your password.")
            ok = False
        if not ok:
            self.error_banner.set_message("Please correct the highlighted fields to sign in.", "danger")
            return
        result = auth_service.begin_login(ident, password, db=get_db())
        status = result.get("status")
        self.password_edit.clear()
        if status == "ok":
            self._finish_login(result)
            return
        if status == "mfa_required":
            dialog = MfaCodeDialog(self, result.get("challenge_id", ""), result.get("user"))
            if dialog.exec() == QDialog.Accepted and dialog.result_data:
                self._finish_login(dialog.result_data)
            return
        if status == "enrollment_required":
            dialog = EnrollmentDialog(self, result)
            if dialog.exec() == QDialog.Accepted and dialog.result_data:
                self._finish_login(dialog.result_data)
            return
        # Generic failure message decided by the authentication backend (never reveals whether an account exists).
        self.error_banner.set_message(result.get("message") or "Sign-in failed.", "danger")

    def _finish_login(self, result: dict) -> None:
        user = result.get("user") or {}
        token = result.get("session_token") or ""
        if not user or not token:
            self.error_banner.set_message("Sign-in failed.", "danger")
            return
        if self.remember_cb.isChecked():
            self.settings.setValue("remembered_email", self.email_edit.text().strip())
        else:
            self.settings.remove("remembered_email")
        self.error_banner.hide()
        self.login_success.emit({"user": user, "session_token": token})

    def show_notice(self, message: str) -> None:
        if message:
            self.error_banner.set_message(message, "warning")

    def forgot_password(self) -> None:
        QMessageBox.information(
            self, "Forgot Password",
            "Password resets are handled locally by a network administrator.\n\n"
            "Ask the Primary Administrator to reset the password for your account.",
        )


class RegisterPage(QWidget):
    show_login = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("authRoot")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self._last_data: dict | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea{background: transparent; border: 0;} QScrollArea > QWidget > QWidget{background: transparent;}")
        root.addWidget(scroll)

        content = QWidget()
        content.setStyleSheet("background: transparent;")
        scroll.setWidget(content)
        outer = QVBoxLayout(content)
        outer.setContentsMargins(24, 18, 24, 14)
        outer.setSpacing(0)
        outer.addStretch(1)

        column = QVBoxLayout()
        column.setSpacing(14)
        column.setAlignment(Qt.AlignHCenter)
        column.addLayout(_brand_header("Bluetooth Desktop FileShare",
                                       "Request Workstation Access to Your Private Bluetooth Network."))

        self.card = QFrame()
        self.card.setObjectName("authCard")
        self.card.setFixedWidth(530)
        self.card_layout = QVBoxLayout(self.card)
        self.card_layout.setContentsMargins(30, 24, 30, 24)
        self.card_layout.setSpacing(11)
        column.addWidget(self.card, 0, Qt.AlignHCenter)
        outer.addLayout(column)
        outer.addStretch(1)

        footer = QLabel(f"Bluetooth Desktop FileShare  ·  Version {__version__}")
        footer.setObjectName("authFooter")
        footer.setAlignment(Qt.AlignCenter)
        outer.addWidget(footer)

        self._build_form()

    # ------------------------------------------------------------- form UI
    def _build_form(self) -> None:
        widgets.clear_layout(self.card_layout)
        title = QLabel("Create your account")
        title.setObjectName("authTitle")
        self.card_layout.addWidget(title)
        subtitle = QLabel("Authorized Device Enrollment — register one account for this Windows workstation.")
        subtitle.setObjectName("authMuted")
        subtitle.setWordWrap(True)
        self.card_layout.addWidget(subtitle)

        notice = QFrame()
        notice.setObjectName("authNotice")
        nl = QHBoxLayout(notice)
        nl.setContentsMargins(11, 8, 11, 8)
        nl.setSpacing(8)
        ic = QLabel()
        ic.setPixmap(theme.icon_pixmap("verified_user", theme.SKY, 17))
        ic.setStyleSheet("background: transparent;")
        nl.addWidget(ic)
        nt = QLabel("Administrator Review Required — your account remains pending until approved by administrators.")
        nt.setStyleSheet("color: #B9D8FA; background: transparent; font-size: 11px;")
        nt.setWordWrap(True)
        nl.addWidget(nt, 1)
        self.card_layout.addWidget(notice)

        self.error_banner = widgets.Banner("", "danger", closable=True)
        self.card_layout.addWidget(self.error_banner)

        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("e.g. Jordan Mercer")
        self.username_edit = QLineEdit()
        self.username_edit.setPlaceholderText("At least 3 characters")
        self.email_edit = QLineEdit()
        self.email_edit.setPlaceholderText("name@workstation.local")
        self.comp_edit = QLineEdit()
        self.comp_edit.setPlaceholderText("This workstation's name")
        self.comp_edit.setText(computer_name())
        self.pass_edit = QLineEdit()
        self.pass_edit.setPlaceholderText("At least 10 characters (upper, lower, number, symbol)")
        self.pass_edit.setEchoMode(QLineEdit.Password)
        self.pass_eye = self.pass_edit.addAction(theme.icon("visibility", "#8FA6C0", 18), QLineEdit.TrailingPosition)
        self.pass_eye.triggered.connect(lambda: self._toggle_eye(self.pass_edit, self.pass_eye))
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setPlaceholderText("Re-enter password")
        self.confirm_edit.setEchoMode(QLineEdit.Password)
        self.confirm_eye = self.confirm_edit.addAction(theme.icon("visibility", "#8FA6C0", 18), QLineEdit.TrailingPosition)
        self.confirm_eye.triggered.connect(lambda: self._toggle_eye(self.confirm_edit, self.confirm_eye))

        grid = QHBoxLayout()
        grid.setSpacing(12)
        col1 = QVBoxLayout()
        col1.setSpacing(10)
        col2 = QVBoxLayout()
        col2.setSpacing(10)

        def add_field(col, label, edit):
            w, err = _auth_field(label, edit)
            col.addWidget(w)
            return err

        self.err_name = add_field(col1, "Full Name", self.name_edit)
        self.err_username = add_field(col1, "Username", self.username_edit)
        self.err_email = add_field(col1, "Email Address", self.email_edit)
        self.err_comp = add_field(col1, "Computer Name", self.comp_edit)
        self.err_pass = add_field(col2, "Password", self.pass_edit)
        self.strength_label = QLabel("Password strength: at least 10 characters with upper, lower, number and symbol")
        self.strength_label.setObjectName("authHint")
        self.strength_label.setWordWrap(True)
        col2.addWidget(self.strength_label)
        self.err_confirm = add_field(col2, "Confirm Password", self.confirm_edit)

        grid.addLayout(col1, 1)
        grid.addLayout(col2, 1)
        self.card_layout.addLayout(grid)

        role_label = QLabel("Computer Type / Requested Role")
        role_label.setObjectName("authLabel")
        self.card_layout.addWidget(role_label)
        self.role_combo = QComboBox()
        self.role_combo.addItem("Regular User (Pending Approval)")
        self.role_combo.addItem("Primary Administrator (Admin-Assigned Only)")
        model = self.role_combo.model()
        for idx in (1, 2):
            item = model.item(idx)
            if item is not None:
                item.setEnabled(False)
        self.card_layout.addWidget(self.role_combo)
        role_hint = QLabel("New users cannot self-assign administrator roles.")
        role_hint.setObjectName("authHint")
        self.card_layout.addWidget(role_hint)

        terms_row = QHBoxLayout()
        terms_row.setSpacing(6)
        self.terms_cb = QCheckBox("I accept the Terms of Use and Private Network Privacy Policy.")
        terms_row.addWidget(self.terms_cb, 1)
        view = widgets.link_button("View policy", self.show_policy)
        terms_row.addWidget(view, 0, Qt.AlignTop)
        self.card_layout.addLayout(terms_row)

        self.register_btn = widgets.make_button("Register Account", kind="primary", on_click=self.submit)
        self.register_btn.setMinimumHeight(42)
        self.card_layout.addWidget(self.register_btn)

        divider = QFrame()
        divider.setObjectName("authDivider")
        divider.setFixedHeight(1)
        self.card_layout.addWidget(divider)

        bottom = QHBoxLayout()
        bottom.addStretch()
        lbl = QLabel("Already have an authorized account?")
        lbl.setObjectName("authMuted")
        bottom.addWidget(lbl)
        bottom.addWidget(widgets.link_button("Return to Login", lambda: self.show_login.emit()))
        bottom.addStretch()
        self.card_layout.addLayout(bottom)

        self.pass_edit.textChanged.connect(self._update_strength)
        for edit in (self.name_edit, self.username_edit, self.email_edit):
            edit.textChanged.connect(lambda _t: self._update_strength(self.pass_edit.text()))
        for edit, err in ((self.name_edit, self.err_name), (self.username_edit, self.err_username),
                          (self.email_edit, self.err_email), (self.comp_edit, self.err_comp),
                          (self.pass_edit, self.err_pass), (self.confirm_edit, self.err_confirm)):
            edit.textChanged.connect(lambda _t, e=edit, er=err: self._clear_field(e, er))
        self.confirm_edit.returnPressed.connect(self.submit)

    def _toggle_eye(self, edit: QLineEdit, action) -> None:
        if edit.echoMode() == QLineEdit.Password:
            edit.setEchoMode(QLineEdit.Normal)
            action.setIcon(theme.icon("visibility_off", "#8FA6C0", 18))
        else:
            edit.setEchoMode(QLineEdit.Password)
            action.setIcon(theme.icon("visibility", "#8FA6C0", 18))

    def _update_strength(self, text: str) -> None:
        # The heuristic meter is UI feedback only; the backend policy is authoritative.
        info = security.estimate_strength(
            text, self.name_edit.text(), self.username_edit.text(), self.email_edit.text())
        if not text:
            self.strength_label.setText("Password strength: at least 10 characters with upper, lower, number and symbol")
            self.strength_label.setStyleSheet("color: #8EA5BF; background: transparent; font-size: 11px;")
            return
        message = f"Password strength: {info['label']} ({len(text)} characters)"
        if info.get("errors") and len(text) >= 10:
            message += " — " + info["errors"][0]
        self.strength_label.setText(message)
        self.strength_label.setStyleSheet(
            f"color: {info.get('color', '#8EA5BF')}; background: transparent; font-size: 11px;")

    def _clear_field(self, edit: QLineEdit, err: QLabel):
        edit.setProperty("invalid", False)
        widgets.repolish(edit)
        err.setText("")
        err.hide()

    def _set_field_error(self, edit: QLineEdit, err: QLabel, message: str):
        edit.setProperty("invalid", True)
        widgets.repolish(edit)
        err.setText(message)
        err.show()

    def reset_for_edit(self) -> None:
        data = self._last_data
        self._build_form()
        if data:
            self.name_edit.setText(data["name"])
            self.username_edit.setText(data["username"])
            self.email_edit.setText(data["email"])
            self.comp_edit.setText(data["computer_name"])
            self.terms_cb.setChecked(True)

    def submit(self) -> None:
        self.error_banner.hide()
        fields = [(self.name_edit, self.err_name), (self.username_edit, self.err_username),
                  (self.email_edit, self.err_email), (self.comp_edit, self.err_comp),
                  (self.pass_edit, self.err_pass), (self.confirm_edit, self.err_confirm)]
        for edit, err in fields:
            self._clear_field(edit, err)
        name = self.name_edit.text().strip()
        username = self.username_edit.text().strip().lower()
        email = self.email_edit.text().strip().lower()
        comp = self.comp_edit.text().strip()
        password = self.pass_edit.text()
        confirm = self.confirm_edit.text()
        ok = True
        if not name:
            self._set_field_error(self.name_edit, self.err_name, "Please enter your full name.")
            ok = False
        if len(username) < 3:
            self._set_field_error(self.username_edit, self.err_username, "Enter a username (at least 3 characters).")
            ok = False
        if "@" not in email or "." not in email.split("@")[-1]:
            self._set_field_error(self.email_edit, self.err_email, "Please enter a valid email address.")
            ok = False
        if not comp:
            self._set_field_error(self.comp_edit, self.err_comp, "Please enter this workstation's name.")
            ok = False
        if not password:
            self._set_field_error(self.pass_edit, self.err_pass, "Enter a password.")
            ok = False
        elif password != confirm:
            self._set_field_error(self.confirm_edit, self.err_confirm, "Passwords do not match.")
            ok = False
        if not self.terms_cb.isChecked():
            self.error_banner.set_message("You must accept the terms and privacy policy to register.", "danger")
            ok = False
        if not ok:
            if not self.error_banner.isVisible():
                self.error_banner.set_message("Please review the highlighted fields before submitting.", "danger")
            return
        success, message, uid = services.register_user(name, username, email, password, comp)
        if not success:
            self.error_banner.set_message(message, "danger")
            low = message.lower()
            if "username" in low and "password" not in low:
                self._set_field_error(self.username_edit, self.err_username, message)
            elif "email" in low and "password" not in low:
                self._set_field_error(self.email_edit, self.err_email, message)
            elif "password" in low:
                self._set_field_error(self.pass_edit, self.err_pass, message)
            elif "workstation" in low or "computer" in low:
                self._set_field_error(self.comp_edit, self.err_comp, message)
            elif "name" in low:
                self._set_field_error(self.name_edit, self.err_name, message)
            return
        self._last_data = {"name": name, "username": username, "email": email, "computer_name": comp}
        self._show_success(name, username, comp)

    def _show_success(self, name: str, username: str, comp: str) -> None:
        widgets.clear_layout(self.card_layout)
        icon = QLabel()
        icon.setFixedSize(56, 56)
        icon.setAlignment(Qt.AlignCenter)
        icon.setPixmap(theme.icon_pixmap("schedule", "#FFD28A", 28))
        icon.setStyleSheet("background: #2B2516; border: 1px solid #6B5626; border-radius: 28px;")
        self.card_layout.addWidget(icon, 0, Qt.AlignHCenter)
        title = QLabel("Registration Submitted for Review")
        title.setObjectName("authTitle")
        title.setAlignment(Qt.AlignCenter)
        self.card_layout.addWidget(title)
        sub = QLabel("Your account will remain pending until approved by the Primary Administrator.")
        sub.setObjectName("authMuted")
        sub.setAlignment(Qt.AlignCenter)
        sub.setWordWrap(True)
        self.card_layout.addWidget(sub)
        self.card_layout.addSpacing(6)

        box = QFrame()
        box.setObjectName("authNotice")
        bl = QVBoxLayout(box)
        bl.setContentsMargins(16, 12, 16, 12)
        bl.setSpacing(8)
        for label, value in (("Username", username), ("Computer Name", comp), ("Full Name", name),
                             ("Assigned Role", "Regular User (Awaiting Administrator Approval)")):
            row = QHBoxLayout()
            l = QLabel(label)
            l.setStyleSheet("color: #90A7C2; background: transparent; font-size: 11px;")
            l.setFixedWidth(120)
            row.addWidget(l)
            v = QLabel(value)
            v.setStyleSheet("color: white; background: transparent; font-weight: 600; font-size: 12px;")
            v.setWordWrap(True)
            row.addWidget(v, 1)
            bl.addLayout(row)
        self.card_layout.addWidget(box)

        back = widgets.make_button("Return to Login", kind="primary", on_click=self._finish_after_register)
        back.setMinimumHeight(40)
        self.card_layout.addWidget(back)
        edit = widgets.link_button("Edit Request", lambda: self._edit_request())
        self.card_layout.addWidget(edit, 0, Qt.AlignHCenter)

    def _finish_after_register(self):
        self.show_login.emit()

    def _edit_request(self):
        # The registration has already been recorded; rebuild the form for a new entry.
        # Editing an already submitted pending request is intentionally not allowed.
        QMessageBox.information(
            self, "Request already submitted",
            "Your registration is already in the approval queue. A second submission would create a duplicate request.\n\n"
            "Return to Login to wait for approval, or contact an administrator if any detail needs correction.",
        )

    def show_policy(self) -> None:
        QMessageBox.information(
            self, "Terms of Use & Private Network Privacy Policy",
            "Bluetooth Desktop FileShare keeps account and workspace data in a local database on this computer.\n\n"
            "• Files are transferred directly to paired FileShare computers over Bluetooth; no cloud service is used.\n"
            "• Private message contents are stored locally for participants and are excluded from audit logs.\n"
            "• New accounts and devices require approval from the Primary Administrator.\n"
            "• Incoming files must pass SHA-256 integrity verification and Microsoft Defender inspection before release.",
        )

    def refresh(self) -> None:
        if self.comp_edit is not None:
            try:
                self.comp_edit.setText(computer_name())
            except Exception:
                pass
