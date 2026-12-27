"""About & Help page."""
from __future__ import annotations

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QFrame, QGridLayout, QHBoxLayout, QLabel, QMessageBox, QVBoxLayout, QWidget,
)

from .. import __version__, security, theme, widgets
from ..config import APP_DIR
from ..widgets import Card, ScrollablePage, page_header

TOPICS: list[tuple[str, str]] = [
    ("Getting Started",
     "After your account is approved by the Primary Administrator, sign in on your authorized Windows "
     "computer and make sure Bluetooth is turned on.\n\n"
     "Check the top header: it shows Bluetooth availability and whether the local private network transport is ready.\n\n"
     "Open Devices to view authorized computers, use Files to send documents, and Messages for private chat."),
    ("How to Send Files",
     "1. Open Files and drag files or folders into the drop zone, or use Browse Files / Browse Folders.\n"
     "2. Select one or more trusted recipients. Each recipient gets an independent Bluetooth transfer session.\n"
     "3. Optionally add an explanatory note and click Send Files.\n"
     "4. The recipient must explicitly accept the incoming file. Files are streamed directly over an RFCOMM channel.\n"
     "5. Track progress, pause, resume, or cancel transfers in Transfers. Delivery only completes after the recipient "
     "confirms SHA-256 integrity and Defender inspection finished."),
    ("How to Receive Files",
     "When an authorized contact sends a file, an Incoming File Request dialog appears on your desktop.\n\n"
     "Accept to receive it into a temporary staging folder. The file is streamed directly from the sender, its SHA-256 "
     "checksum is verified, and Microsoft Defender inspects it before it is released to your Downloads folder.\n\n"
     "Threats are blocked and quarantined. If inspection cannot complete, the file is kept but marked Unverified in the "
     "Security Centre — review it before opening. Duplicate names are never silently overwritten."),
    ("How to Connect Devices",
     "Both computers must be paired/connected over Bluetooth and be running Bluetooth Desktop FileShare.\n\n"
     "An administrator opens Network & Devices, discovers the nearby radio (or adds its Bluetooth address manually), "
     "and submits an admission request. The Primary Administrator approves it before the device is trusted and authorized.\n\n"
     "Use Check Availability to verify reachability with a Bluetooth handshake."),
    ("Troubleshooting Bluetooth",
     "• 'No usable Bluetooth RFCOMM adapter' — the computer has no Bluetooth radio, the radio is off, or the "
     "Bluetooth RFCOMM service is unavailable. Check Windows Settings → Bluetooth & devices.\n"
     "• 'Could not reach the device' — the other computer is out of range, Bluetooth is off, or FileShare is not running there.\n"
     "• 'Connection refused' — the remote FileShare is not accepting connections yet, or the device is not authorized.\n"
     "• 'Channel already in use' — another instance of FileShare is already running on channel 15.\n"
     "• Messages queued — the contact is offline; queued messages send once it is reachable."),
    ("Security and Privacy Guide",
     "• Every incoming file is checked with SHA-256 for integrity and separately inspected by Microsoft Defender.\n"
     "• SHA-256 only proves the bytes match what the sender hashed — it is not a malware verdict.\n"
     "• Files that Defender cannot inspect remain Unverified; nothing claims a file is completely virus-free.\n"
     "• Confirmed malware is moved to quarantine and can only be permanently deleted, never released.\n"
     "• Private message contents are stored locally for participants and are never written to the audit log."),
    ("Frequently Asked Questions",
     "Q: Does this app need a cloud server or MongoDB?\n"
     "A: No. Accounts, transfers, messages, approvals and audit events are stored in a local SQLite database under "
     f"{APP_DIR}.\n\n"
     "Q: Who can approve sensitive changes?\n"
     "A: The active Primary Administrator approves each request once. Pending old two-administrator requests without "
     "valid signed request data are kept in history as expired and must be submitted again.\n\n"
     "Q: What is Safe Mode?\n"
     "A: An audited incident posture. Authentication, device authorization, integrity checks and Defender inspection "
     "remain enforced.\n\n"
     "Q: Can I recover a file that was quarantined?\n"
     "A: No. Confirmed detections can only be permanently deleted."),
]

FEATURES = [
    ("folder", "Secure File Sharing", "Independent per-recipient transfer sessions with recipient consent and SHA-256 verification."),
    ("lock", "Private Messaging", "Private conversations with offline message queuing. Message text is excluded from audit logs."),
    ("gavel", "Primary Administrator Control", "One active Primary Administrator reviews and approves sensitive network changes."),
    ("bluetooth", "Bluetooth Peer-to-Peer Communication", "Direct computer-to-computer communication over Bluetooth without external cloud servers."),
    ("shield", "Microsoft Defender Integration", "Mandatory recipient-side malware inspection before received files are made available."),
    ("verified_user", "Network Authorization", "Only administrator-authorized computers can join the network; unapproved devices are blocked."),
]


class HelpPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.current_topic = 0

    def refresh(self) -> None:
        self.clear()
        self.body.addWidget(page_header(
            "About & Help",
            "Product information, key capabilities, step-by-step guides, and Bluetooth troubleshooting resources.",
        ))

        # About card
        about = QFrame()
        about.setObjectName("card")
        al = QHBoxLayout(about)
        al.setContentsMargins(20, 18, 20, 18)
        al.setSpacing(16)
        logo = QLabel()
        logo.setFixedSize(64, 64)
        logo.setAlignment(Qt.AlignCenter)
        logo.setPixmap(theme.icon_pixmap("laptop", theme.BLUE, 30))
        logo.setStyleSheet("background: #EAF4FF; border-radius: 16px;")
        al.addWidget(logo, 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(4)
        t = QLabel("Bluetooth Desktop FileShare")
        t.setStyleSheet("font-size: 18px; font-weight: 700;")
        col.addWidget(t)
        ver = QLabel(f"Version {__version__}")
        ver.setObjectName("blueLink")
        col.addWidget(ver)
        desc = QLabel("A secure, private desktop application for direct Bluetooth file sharing and messaging between "
                      "administrator-authorized Windows computers.")
        desc.setObjectName("muted")
        desc.setWordWrap(True)
        col.addWidget(desc)
        footer = QLabel("© 2026 Bluetooth Desktop FileShare. Local-first application — no cloud service, no external database.")
        footer.setObjectName("mutedSmall")
        footer.setWordWrap(True)
        col.addWidget(footer)
        btns = QHBoxLayout()
        btns.setSpacing(8)
        btns.addWidget(widgets.make_button("Check for Updates", "refresh", "secondary", on_click=self.check_updates,
                                           icon_color=theme.BLUE))
        btns.addWidget(widgets.make_button("View Documentation", "description", "secondary", on_click=self.open_docs,
                                           icon_color=theme.BLUE))
        btns.addWidget(widgets.make_button("Contact Support", "chat", "secondary", on_click=self.contact_support,
                                           icon_color=theme.BLUE))
        btns.addStretch()
        col.addLayout(btns)
        support = QLabel('Support email: <a href="mailto:akongsehklose2@gmail.com">akongsehklose2@gmail.com</a>')
        support.setObjectName("mutedSmall")
        support.setOpenExternalLinks(True)
        col.addWidget(support)
        al.addLayout(col, 1)
        self.body.addWidget(about)

        # Key features
        feat_card = Card("Key Features")
        grid = QGridLayout()
        grid.setSpacing(10)
        for i, (ic, title, text) in enumerate(FEATURES):
            box = QFrame()
            box.setObjectName("subCard")
            bl = QVBoxLayout(box)
            bl.setContentsMargins(12, 11, 12, 11)
            bl.setSpacing(4)
            top = QHBoxLayout()
            top.setSpacing(8)
            top.addWidget(theme.icon_label(ic, theme.BLUE, 18))
            tl = QLabel(title)
            tl.setStyleSheet("font-weight: 700; font-size: 12px;")
            tl.setWordWrap(True)
            top.addWidget(tl, 1)
            bl.addLayout(top)
            dl = QLabel(text)
            dl.setObjectName("muted")
            dl.setWordWrap(True)
            bl.addWidget(dl)
            grid.addWidget(box, i // 3, i % 3)
        for c in range(3):
            grid.setColumnStretch(c, 1)
        feat_card.add_layout(grid)
        self.body.addWidget(feat_card)

        # Help topics
        help_card = Card("Help & Support", "Select a topic to view step-by-step guidance and troubleshooting tips.")
        split = QHBoxLayout()
        split.setSpacing(14)
        left = QVBoxLayout()
        left.setSpacing(5)
        self.topic_rows: list[QFrame] = []
        for idx, (title, _body) in enumerate(TOPICS):
            row = QFrame()
            row.setObjectName("listRow")
            row.setCursor(Qt.PointingHandCursor)
            row.setProperty("clickable", "true")
            rl = QHBoxLayout(row)
            rl.setContentsMargins(11, 9, 11, 9)
            rl.setSpacing(8)
            ic = theme.icon_label("menu_book" if idx == 0 else "description", theme.BLUE if idx == 0 else theme.MUTED, 16)
            rl.addWidget(ic)
            lbl = QLabel(title)
            lbl.setStyleSheet("font-weight: 600; font-size: 12px;")
            rl.addWidget(lbl, 1)
            rl.addWidget(theme.icon_label("chevron_right", theme.MUTED_LIGHT, 16))
            row.mousePressEvent = lambda _e, i=idx: self.select_topic(i)
            left.addWidget(row)
            self.topic_rows.append(row)
        left.addStretch()
        left_wrap = QWidget()
        left_wrap.setLayout(left)
        left_wrap.setFixedWidth(300)
        split.addWidget(left_wrap)

        self.detail = QFrame()
        self.detail.setObjectName("detailPanel")
        self.detail_layout = QVBoxLayout(self.detail)
        self.detail_layout.setContentsMargins(18, 16, 18, 16)
        self.detail_layout.setSpacing(8)
        split.addWidget(self.detail, 1)
        help_card.add_layout(split)
        self.body.addWidget(help_card)
        self.body.addStretch()
        self._render_topic()

    def _render_topic(self):
        widgets.clear_layout(self.detail_layout)
        title, body = TOPICS[self.current_topic]
        head = QHBoxLayout()
        head.setSpacing(8)
        head.addWidget(theme.icon_label("menu_book", theme.BLUE, 18))
        tl = QLabel(title)
        tl.setStyleSheet("font-size: 14px; font-weight: 700;")
        head.addWidget(tl, 1)
        self.detail_layout.addLayout(head)
        for para in body.split("\n"):
            if not para.strip():
                self.detail_layout.addSpacing(2)
                continue
            lbl = QLabel(para)
            lbl.setWordWrap(True)
            lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lbl.setStyleSheet("font-size: 12px; color: #25364D;")
            self.detail_layout.addWidget(lbl)
        self.detail_layout.addStretch()
        for i, row in enumerate(self.topic_rows):
            row.setProperty("selected", "true" if i == self.current_topic else "false")
            widgets.repolish(row)

    def select_topic(self, idx: int):
        self.current_topic = idx
        self._render_topic()

    def check_updates(self):
        QMessageBox.information(
            self, "Check for Updates",
            f"Bluetooth Desktop FileShare {__version__} is the installed version.\n\n"
            "This build has no remote update server configured. Updates are applied by replacing the application "
            "folder with a newer signed build from your network administrator.",
        )

    def open_docs(self):
        readme = APP_DIR / "README.md"
        candidates = [readme, APP_DIR.parent / "README.md"]
        # Look next to the application package too.
        try:
            from .. import config
            candidates.insert(0, config.APP_DIR / "README.md")
        except Exception:
            pass
        import sys
        from pathlib import Path
        project_readme = Path(__file__).resolve().parents[2] / "README.md"
        candidates.append(project_readme)
        for c in candidates:
            if c.is_file():
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(c)))
                return
        QMessageBox.information(
            self, "Documentation",
            "The README.md file was not found. Key concepts:\n\n"
            "• Local SQLite database in " + str(APP_DIR) + "\n"
            "• Bluetooth RFCOMM channel 15 for direct peer transfers\n"
            "• Microsoft Defender inspection for every incoming file\n"
            "• One active Primary Administrator approves sensitive network changes",
        )

    def contact_support(self):
        address = "akongsehklose2@gmail.com"
        opened = QDesktopServices.openUrl(QUrl(f"mailto:{address}?subject=Bluetooth%20Desktop%20FileShare%20Support"))
        if not opened:
            QMessageBox.information(self, "Contact Support",
                                    f"Your email app could not be opened. Send your message to {address}.")
