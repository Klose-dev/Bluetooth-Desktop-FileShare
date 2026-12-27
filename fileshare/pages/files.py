"""File sharing: choose files/folders, pick recipients, queue Bluetooth transfers."""
from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QSizePolicy, QTextEdit, QVBoxLayout, QWidget,
)

from .. import security, services, theme, widgets
from ..db import get_db, now_str
from ..widgets import Banner, Card, Pill, ScrollablePage, empty_state, page_header

DOC_TYPES = {
    ".pdf": "PDF Document", ".doc": "Word Document", ".docx": "Word Document",
    ".xls": "Excel Spreadsheet", ".xlsx": "Excel Spreadsheet", ".csv": "CSV Spreadsheet",
    ".ppt": "Presentation", ".pptx": "Presentation", ".txt": "Text Document",
    ".md": "Markdown Document", ".zip": "ZIP Archive", ".7z": "7Z Archive", ".rar": "RAR Archive",
    ".png": "PNG Image", ".jpg": "JPEG Image", ".jpeg": "JPEG Image", ".gif": "GIF Image",
    ".mp4": "Video", ".mov": "Video", ".mp3": "Audio", ".fig": "Design File",
}


def describe_file(path: Path) -> dict:
    if path.is_dir():
        files = 0
        size = 0
        for root, _dirs, names in os.walk(path):
            for n in names:
                try:
                    size += (Path(root) / n).stat().st_size
                    files += 1
                except OSError:
                    pass
        return {"path": str(path), "name": path.name, "is_folder": True, "files": files,
                "size": size, "type_label": f"Folder Archive · {files} file{'s' if files != 1 else ''}"}
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    label = DOC_TYPES.get(path.suffix.lower(), "File")
    return {"path": str(path), "name": path.name, "is_folder": False, "files": 1,
            "size": size, "type_label": label}


class DropZone(QFrame):
    files_dropped = Signal(list)

    def __init__(self, on_browse_files, on_browse_folders, parent=None):
        super().__init__(parent)
        self.setObjectName("dropZone")
        self.setAcceptDrops(True)
        self.setMinimumHeight(210)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(8)
        lay.setAlignment(Qt.AlignCenter)
        circle = QLabel()
        circle.setFixedSize(44, 44)
        circle.setAlignment(Qt.AlignCenter)
        circle.setPixmap(theme.icon_pixmap("cloud_upload", theme.BLUE, 22))
        circle.setStyleSheet("background: #DCEBFF; border-radius: 22px;")
        lay.addWidget(circle, 0, Qt.AlignHCenter)
        title = QLabel("Drag and drop files or folders here")
        title.setStyleSheet("font-size: 13px; font-weight: 700; color: #1B2B40;")
        title.setAlignment(Qt.AlignCenter)
        lay.addWidget(title)
        sub = QLabel("Duplicate filenames are never silently overwritten on the recipient’s computer.")
        sub.setObjectName("muted")
        sub.setAlignment(Qt.AlignCenter)
        sub.setWordWrap(True)
        lay.addWidget(sub)
        buttons = QHBoxLayout()
        buttons.setSpacing(9)
        buttons.addStretch()
        b1 = widgets.make_button("Browse Files", "attach", "primary", on_browse_files)
        b2 = widgets.make_button("Browse Folders", "folder_open", "secondary", on_browse_folders, icon_color=theme.BLUE)
        buttons.addWidget(b1)
        buttons.addWidget(b2)
        buttons.addStretch()
        lay.addSpacing(4)
        lay.addLayout(buttons)

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setProperty("dragging", True)
            widgets.repolish(self)

    def dragLeaveEvent(self, event):
        self.setProperty("dragging", False)
        widgets.repolish(self)

    def dropEvent(self, event):
        self.setProperty("dragging", False)
        widgets.repolish(self)
        paths = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
        if paths:
            self.files_dropped.emit(paths)


class FilesPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.selected_items: list[dict] = []
        self.checked: set[int] = set()
        self.note_text = ""
        self._recipient_rows: list[tuple[int, QWidget, str]] = []
        self._built_once = False

    # ------------------------------------------------------------ selection
    def _add_paths(self, paths: list[str]) -> None:
        existing = {item["path"] for item in self.selected_items}
        for raw in paths:
            p = Path(raw)
            if not p.exists() or str(p) in existing:
                continue
            self.selected_items.append(describe_file(p))
            existing.add(str(p))
        self._rebuild()

    def browse_files(self):
        paths, _ = QFileDialog.getOpenFileNames(self, "Select files to share")
        if paths:
            self._add_paths(paths)

    def browse_folders(self):
        folder = QFileDialog.getExistingDirectory(self, "Select a folder to share")
        if folder:
            self._add_paths([folder])

    def _remove_item(self, path: str):
        self.selected_items = [i for i in self.selected_items if i["path"] != path]
        self._rebuild()

    # ---------------------------------------------------------------- view
    def refresh(self) -> None:
        self._rebuild()

    def _rebuild(self) -> None:
        if getattr(self, "note_edit", None) is not None:
            self.note_text = self.note_edit.toPlainText()
        self.clear()
        shell = self.shell
        user = shell.user
        db = get_db()
        self._built_once = True

        self.body.addWidget(page_header(
            "File Sharing",
            "Select files or folders and send them securely to one or more trusted computers over Bluetooth.",
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)

        # ---- top columns
        top = QHBoxLayout()
        top.setSpacing(16)
        left_col = QVBoxLayout()
        left_col.setSpacing(16)
        right_col = QVBoxLayout()
        right_col.setSpacing(16)

        # 1. Share Files
        count = len(self.selected_items)
        total = sum(i["size"] for i in self.selected_items)
        count_pill = Pill(f"{count} item{'s' if count != 1 else ''} ({services.fmt_size(total)})" if count else "No items selected",
                          "info" if count else "neutral")
        share_card = Card("1. Share Files",
                          "Drag and drop files or folders below, or browse from your computer.",
                          right_widget=count_pill)
        drop = DropZone(self.browse_files, self.browse_folders)
        drop.files_dropped.connect(self._add_paths)
        share_card.add(drop)
        sel_label = widgets.section_label("Selected Items")
        share_card.add(sel_label)
        if self.selected_items:
            for item in self.selected_items:
                row = QFrame()
                row.setObjectName("subCard")
                rl = QHBoxLayout(row)
                rl.setContentsMargins(10, 7, 8, 7)
                rl.setSpacing(10)
                ic = QLabel()
                ic.setFixedSize(30, 30)
                ic.setAlignment(Qt.AlignCenter)
                ic.setPixmap(theme.icon_pixmap("folder_zip" if item["is_folder"] else "description", theme.BLUE, 18))
                ic.setStyleSheet("background: #EAF4FF; border-radius: 8px;")
                rl.addWidget(ic)
                col = QVBoxLayout()
                col.setSpacing(0)
                nm = QLabel(item["name"])
                nm.setStyleSheet("font-weight: 600; font-size: 12px;")
                col.addWidget(nm)
                meta = QLabel(f"{item['type_label']} · {services.fmt_size(item['size'])}")
                meta.setObjectName("mutedSmall")
                col.addWidget(meta)
                rl.addLayout(col, 1)
                rl.addWidget(widgets.icon_button("close", "Remove from selection",
                                                 lambda _=False, p=item["path"]: self._remove_item(p),
                                                 color=theme.MUTED, size=16, button_size=28))
                share_card.add(row)
        else:
            hint = QLabel("No files selected yet. Choose files or a folder above to prepare a transfer.")
            hint.setObjectName("muted")
            share_card.add(hint)
        left_col.addWidget(share_card)
        left_col.addStretch()

        # 2. Select Recipients
        recipients = db.query(
            "SELECT * FROM devices WHERE authorized=1 AND trusted=1 ORDER BY online DESC, name ASC")
        valid_ids = {r["id"] for r in recipients}
        self.checked &= valid_ids
        sel_pill = Pill(f"{len(self.checked)} selected", "info" if self.checked else "neutral")
        self.sel_pill = sel_pill
        rec_card = Card("2. Select Recipients", right_widget=sel_pill)
        search = widgets.SearchBox("Search trusted devices or owners…")
        search.textChanged.connect(self._filter_recipients)
        rec_card.add(search)
        self._recipient_rows = []
        if recipients:
            for dev in recipients:
                row = QFrame()
                row.setObjectName("subCard")
                rl = QHBoxLayout(row)
                rl.setContentsMargins(10, 8, 10, 8)
                rl.setSpacing(8)
                cb = QCheckBox()
                cb.setChecked(dev["id"] in self.checked)
                cb.stateChanged.connect(lambda state, did=dev["id"]: self._toggle_recipient(did, state))
                rl.addWidget(cb)
                col = QVBoxLayout()
                col.setSpacing(0)
                nm = QLabel(dev["name"])
                nm.setStyleSheet("font-weight: 700; font-size: 12px;")
                col.addWidget(nm)
                ow = QLabel(dev.get("owner_name") or "—")
                ow.setObjectName("mutedSmall")
                col.addWidget(ow)
                rl.addLayout(col, 1)
                online = bool(dev.get("online"))
                rl.addWidget(Pill("Connected" if online else "Offline", "success" if online else "neutral"))
                rec_card.add(row)
                self._recipient_rows.append((dev["id"], row, f"{dev['name']} {dev.get('owner_name') or ''}".lower()))
        else:
            rec_card.add(empty_state("devices", "No trusted recipients yet",
                                     "Pair a computer, add it in Devices, and have administrators admit it."))
        note = QLabel("Each recipient gets an independent transfer session. One rejection or failure never stops other transfers.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        rec_card.add(note)
        right_col.addWidget(rec_card)

        # 3. Transfer Details
        details = Card("3. Transfer Details")
        det_label = QLabel("Explanatory Message (Optional)")
        det_label.setObjectName("fieldLabel")
        details.add(det_label)
        self.note_edit = QTextEdit()
        self.note_edit.setPlaceholderText("Add a brief note for the recipients (e.g., Q4 budget review and design assets)…")
        self.note_edit.setFixedHeight(72)
        self.note_edit.setPlainText(self.note_text)
        details.add(self.note_edit)
        safety = QFrame()
        safety.setObjectName("banner")
        safety.setProperty("tone", "info")
        sl = QHBoxLayout(safety)
        sl.setContentsMargins(10, 8, 10, 8)
        sl.setSpacing(8)
        sl.addWidget(theme.icon_label("verified_user", theme.BLUE, 17), 0, Qt.AlignTop)
        sn = QLabel("Recipients must accept incoming transfers. Received files are never opened automatically.")
        sn.setObjectName("bannerText")
        sn.setWordWrap(True)
        sl.addWidget(sn, 1)
        details.add(safety)
        self.send_btn = widgets.make_button("Send Files", "send", "primary", on_click=self.send_files)
        self.send_btn.setMinimumHeight(40)
        details.add(self.send_btn)
        right_col.addWidget(details)
        right_col.addStretch()

        top.addLayout(left_col, 3)
        top.addLayout(right_col, 2)
        self.body.addLayout(top)

        # 4. Recent transfers
        recent = db.query(
            "SELECT * FROM transfers WHERE user_id=? AND direction='Outgoing' ORDER BY id DESC LIMIT 8", (user["id"],))
        recent_card = Card("4. Recent Transfers",
                           "Independent per-recipient transfer sessions and their live delivery states.")
        table = widgets.make_table(["Filename", "Recipient", "Transfer Date", "Transfer Status", "Action"],
                                   column_widths={0: 200, 1: 220, 2: 150, 3: 160, 4: 110}, stretch_col=1,
                                   row_height=42)
        table.setRowCount(len(recent))
        for i, t in enumerate(recent):
            widgets.table_cell(table, i, 0, t["filename"], bold=True)
            widgets.table_cell(table, i, 1, f"{t['peer_name']} ({t['peer_device'] or 'device'})")
            widgets.table_cell(table, i, 2, services.fmt_datetime(t["created_at"]))
            widgets.table_pill(table, i, 3, t["status"])
            btn = widgets.link_button("View Details", lambda _=False, tid=t["id"]: shell.open_transfer(tid))
            widgets.table_widget_cell(table, i, 4, btn)
        table.setMinimumHeight(max(140, 44 * len(recent) + 44) if recent else 150)
        recent_card.add(table)
        self.body.addWidget(recent_card)
        self.body.addStretch()

    def _filter_recipients(self, text: str) -> None:
        needle = text.strip().lower()
        for _did, row, hay in self._recipient_rows:
            row.setVisible(not needle or needle in hay)

    def _toggle_recipient(self, did: int, state: int) -> None:
        if state == Qt.Checked.value or state == 2:
            self.checked.add(did)
        else:
            self.checked.discard(did)
        if hasattr(self, "sel_pill"):
            self.sel_pill.set_text(f"{len(self.checked)} selected")
            self.sel_pill.set_tone("info" if self.checked else "neutral")

    # ------------------------------------------------------------- sending
    def _show(self, message: str, tone: str = "info"):
        self.status_banner.set_message(message, tone)

    def send_files(self) -> None:
        shell = self.shell
        if not self.selected_items:
            self._show("Choose at least one file or folder before sending.", "warning")
            return
        if not self.checked:
            self._show("Select at least one trusted recipient.", "warning")
            return
        if not shell.bt.available and shell.bt.mode != "tcp":
            self._show(f"Bluetooth transport is unavailable: {shell.bt.availability_reason}", "danger")
            return
        db = get_db()
        recipients = db.query(
            f"SELECT * FROM devices WHERE id IN ({','.join('?' * len(self.checked))})", tuple(self.checked))
        if not recipients:
            self._show("The selected recipients are no longer available.", "warning")
            return
        note = self.note_edit.toPlainText().strip()[:500]
        user = shell.user

        # Prepare files (folders are archived once and reused for every recipient).
        prepared: list[dict] = []
        for item in self.selected_items:
            p = Path(item["path"])
            if not p.exists():
                self._show(f"{item['name']} no longer exists on disk.", "danger")
                return
            if item["is_folder"]:
                archive = theme.APP_DIR if False else None
                from ..config import STAGING_DIR
                archive = STAGING_DIR / f"{item['name']}_{uuid.uuid4().hex[:6]}.zip"
                try:
                    shutil.make_archive(str(archive)[:-4], "zip", root_dir=str(p))
                except Exception as exc:
                    self._show(f"Could not archive folder {item['name']}: {exc}", "danger")
                    return
                source = archive
                filename = f"{item['name']}.zip"
            else:
                source = p
                filename = p.name
            try:
                sha = security.sha256_file(source)
                size = source.stat().st_size
            except Exception as exc:
                self._show(f"Could not read {filename}: {exc}", "danger")
                return
            prepared.append({"source": source, "filename": filename, "sha": sha, "size": size})

        created = 0
        missing_address = []
        for recip in recipients:
            for pf in prepared:
                tid = db.execute(
                    "INSERT INTO transfers(user_id,filename,direction,peer_device_id,peer_name,peer_device,peer_address,"
                    "size_bytes,sha256,status,progress,note,source_path,transfer_token,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (user["id"], pf["filename"], "Outgoing", recip["id"], recip.get("owner_name") or recip["name"],
                     recip["name"], recip.get("address") or "", pf["size"], pf["sha"], "Connecting", 0,
                     note, str(pf["source"]), uuid.uuid4().hex, now_str(), now_str()),
                )
                transfer_row = db.one("SELECT transfer_token FROM transfers WHERE id=?", (tid,))
                cid = services.get_or_create_conversation(
                    user["id"], recip["id"], kind="transfer", transfer_id=tid,
                    transfer_token=transfer_row["transfer_token"],
                    title=f"{pf['filename']} · {recip.get('owner_name') or recip['name']}")
                db.execute("UPDATE transfers SET conversation_id=? WHERE id=?", (cid, tid))
                created += 1
                if not recip.get("address"):
                    db.execute(
                        "UPDATE transfers SET status='Failed', error=?, updated_at=? WHERE id=?",
                        ("This device has no Bluetooth address yet. Discover and pair it first.", now_str(), tid),
                    )
                    missing_address.append(recip["name"])
                else:
                    shell.bt.send_file(tid, recip["address"])
        services.audit(user["email"], "File transfer queued",
                       f"{len(prepared)} file(s) to {len(recipients)} recipient(s)", "Transfers", "Info")
        if missing_address:
            self._show(f"Queued {created} session(s). Some recipients had no Bluetooth address: "
                       f"{', '.join(sorted(set(missing_address)))}. Those sessions failed.", "warning")
        else:
            self._show(f"Independent transfer sessions created ({created}). Waiting for recipient acceptance where reachable.", "success")
        self.selected_items = []
        self.note_text = ""
        self.note_edit.setPlainText("")
        self._rebuild()
        # Keep the confirmation visible after rebuild.
        self.status_banner.set_message(
            f"Independent transfer sessions created ({created}). Track live delivery states below or in Transfers.",
            "success",
        )
