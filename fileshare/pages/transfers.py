"""File transfer management: monitor, pause, resume, cancel and inspect transfers."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog, QFrame, QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget,
)

from .. import security, services, theme, widgets
from ..db import get_db
from ..widgets import Banner, Card, Pill, ScrollablePage, empty_state, page_header

ACTIVE_STATUSES = ("Waiting for Acceptance", "Connecting", "Transferring", "Paused", "Queued")


class TransferDetailDialog(QDialog):
    def __init__(self, shell, tid: int, parent=None):
        super().__init__(parent or shell)
        self.setWindowTitle("Transfer Details")
        self.setMinimumWidth(520)
        self.tid = tid
        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 20, 22, 18)
        outer.setSpacing(12)
        t = get_db().one("SELECT * FROM transfers WHERE id=?", (tid,))
        if not t:
            outer.addWidget(QLabel("Transfer not found."))
            return
        head = QHBoxLayout()
        col = QVBoxLayout()
        col.setSpacing(2)
        name = QLabel(t["filename"])
        name.setStyleSheet("font-size: 17px; font-weight: 700;")
        col.addWidget(name)
        sub = QLabel(f"{t['direction']} · {services.fmt_size(t['size_bytes'])} · {services.fmt_datetime(t['created_at'])}")
        sub.setObjectName("muted")
        col.addWidget(sub)
        head.addLayout(col, 1)
        head.addWidget(Pill(t["status"], widgets.status_tone(t["status"])[0], widgets.status_tone(t["status"])[1]), 0, Qt.AlignTop)
        outer.addLayout(head)
        outer.addWidget(widgets.divider())
        card = QFrame()
        card.setObjectName("subCard")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(14, 12, 14, 12)
        cl.setSpacing(8)
        cl.addWidget(widgets.info_row("Direction", t["direction"]))
        cl.addWidget(widgets.info_row("Peer", f"{t['peer_name']} ({t['peer_device'] or 'unknown device'})"))
        cl.addWidget(widgets.info_row("Bluetooth Address", t["peer_address"] or "—"))
        cl.addWidget(widgets.info_row("File Size", services.fmt_size(t["size_bytes"])))
        cl.addWidget(widgets.info_row("SHA-256", (t["sha256"][:32] + "…") if t["sha256"] else "Not recorded"))
        if t["note"]:
            cl.addWidget(widgets.info_row("Note", t["note"]))
        if t["error"]:
            cl.addWidget(widgets.info_row("Last Error", t["error"], theme.RED))
        if t["saved_path"]:
            cl.addWidget(widgets.info_row("Saved To", t["saved_path"]))
        outer.addWidget(card)

        prog = QHBoxLayout()
        bar = QProgressBar()
        bar.setRange(0, 100)
        bar.setValue(int(t["progress"] or 0))
        bar.setTextVisible(False)
        prog.addWidget(bar, 1)
        pct = QLabel(f"{int(t['progress'] or 0)}%")
        pct.setStyleSheet("font-weight: 700;")
        prog.addWidget(pct)
        outer.addLayout(prog)
        if t["speed"]:
            sp = QLabel(f"Transfer speed: {t['speed']}")
            sp.setObjectName("muted")
            outer.addWidget(sp)

        latest = get_db().one(
            "SELECT * FROM inspections WHERE user_id=? AND filename=? ORDER BY id DESC LIMIT 1",
            (t["user_id"], t["filename"]),
        )
        if latest:
            sec = QFrame()
            sec.setObjectName("listRow")
            sl = QVBoxLayout(sec)
            sl.setContentsMargins(12, 10, 12, 10)
            sl.setSpacing(4)
            top = QHBoxLayout()
            lab = QLabel("Verification & Inspection")
            lab.setStyleSheet("font-weight: 700; font-size: 12px;")
            top.addWidget(lab, 1)
            tone = "success" if "No Threats" in latest["result"] else ("danger" if "Threat" in latest["result"] else "warning")
            top.addWidget(Pill(latest["result"], tone, "verified_user" if tone == "success" else "warning"))
            sl.addLayout(top)
            det = QLabel(f"{latest['integrity']} · {latest['detail']}")
            det.setObjectName("muted")
            det.setWordWrap(True)
            sl.addWidget(det)
            outer.addWidget(sec)
        elif t["status"] == "Completed":
            outer.addWidget(Banner("SHA-256 integrity verification and Defender inspection were not recorded for this transfer.", "warning", closable=False))
        else:
            outer.addWidget(Banner("Verification & inspection run after the full file arrives at the recipient. "
                                   "Nothing is marked delivered before that finishes.", "info", closable=False))

        btns = QHBoxLayout()
        btns.addStretch()
        if t.get("conversation_id"):
            btns.addWidget(widgets.make_button(
                "Open Transfer Chat", "chat", "secondary",
                on_click=lambda cid=t["conversation_id"]: self._open_transfer_chat(cid),
                icon_color=theme.BLUE))
        if t["direction"] == "Incoming" and t["saved_path"] and Path(t["saved_path"]).exists():
            open_btn = widgets.make_button("Open Received Folder", "folder_open", "secondary",
                                           on_click=lambda: QDesktopServices.openUrl(
                                               QUrl.fromLocalFile(str(Path(t["saved_path"]).parent))),
                                           icon_color=theme.BLUE)
            btns.addWidget(open_btn)
        if t["status"] in ACTIVE_STATUSES:
            if t["status"] in ("Connecting", "Waiting for Acceptance", "Transferring", "Paused"):
                if shell.bt.is_live(tid):
                    if t["status"] == "Paused":
                        btn = widgets.make_button("Resume", "play", "softPrimary",
                                                  on_click=lambda: (shell.bt.resume_transfer(tid), self.accept()))
                    else:
                        btn = widgets.make_button("Pause", "pause", "softPrimary",
                                                  on_click=lambda: (shell.bt.pause_transfer(tid), self.accept()))
                    btns.addWidget(btn)
                else:
                    hint = QLabel("No live session attached to this record")
                    hint.setObjectName("mutedSmall")
                    btns.addWidget(hint)
            cancel = widgets.make_button("Cancel Transfer", "close", "dangerButton",
                                         on_click=lambda: (shell.bt.cancel_transfer(tid), self.accept()))
            btns.addWidget(cancel)
        close = widgets.make_button("Close", None, "primary", on_click=self.accept)
        btns.addWidget(close)
        outer.addLayout(btns)

    def _open_transfer_chat(self, conversation_id: int) -> None:
        self.shell.navigate("messages")
        page = self.shell.pages.get("messages")
        if page:
            page.open_conversation(int(conversation_id))
        self.accept()


class TransfersPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.selected_id: int | None = None

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        uid = shell.user["id"]
        db = get_db()

        new_btn = widgets.make_button("New File Transfer", "upload", "primary",
                                      on_click=lambda: shell.navigate("files"))
        self.body.addWidget(page_header(
            "File Transfer Management",
            "Monitor, pause, resume, or cancel individual Bluetooth file transfers and review verification status.",
            [new_btn],
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)

        rows = db.query("SELECT * FROM transfers WHERE user_id=? ORDER BY id DESC", (uid,))
        active = [r for r in rows if r["status"] in ACTIVE_STATUSES]
        completed = [r for r in rows if r["status"] == "Completed"]
        failed = [r for r in rows if r["status"] == "Failed"]
        cancelled = [r for r in rows if r["status"] == "Cancelled"]

        tiles = QHBoxLayout()
        tiles.setSpacing(14)
        for title, value, note, ic in (
            ("Active Transfers", len(active), "Connecting, transferring, paused or awaiting acceptance", "sync"),
            ("Completed Transfers", len(completed), "Verified and saved", "check_circle"),
            ("Failed Transfers", len(failed), "Blocked, unreachable or rejected", "error"),
            ("Cancelled Transfers", len(cancelled), "Stopped before completion", "block"),
        ):
            tiles.addWidget(widgets.StatTile(title, value, note, ic), 1)
        self.body.addLayout(tiles)

        info = QFrame()
        info.setObjectName("banner")
        info.setProperty("tone", "info")
        il = QHBoxLayout(info)
        il.setContentsMargins(12, 9, 12, 9)
        il.setSpacing(8)
        il.addWidget(theme.icon_label("verified_user", theme.BLUE, 17))
        txt = QLabel("Transfers require integrity & Defender inspection before completion. "
                     "Received files are only released after SHA-256 checksum verification and Microsoft Defender inspection.")
        txt.setObjectName("bannerText")
        txt.setWordWrap(True)
        il.addWidget(txt, 1)
        self.body.addWidget(info)

        card = Card("Transfer Sessions", "Every transfer is an independent session. Select View Details for per-file verification results.")
        table = widgets.make_table(
            ["File Name", "Peer", "Size", "Progress", "Speed", "Status", "Date", "Actions"],
            column_widths={0: 200, 1: 170, 2: 80, 3: 130, 4: 85, 5: 150, 6: 115, 7: 128},
            stretch_col=0, row_height=46,
        )
        table.setRowCount(len(rows))
        for i, t in enumerate(rows):
            name = t["filename"]
            widgets.table_cell(table, i, 0, name, bold=True, tooltip=name)
            peer = t["peer_name"] + (f"\n{t['peer_device']}" if t["peer_device"] else "")
            widgets.table_cell(table, i, 1, peer, tooltip=f"{t['direction']} · {t['peer_name']} ({t['peer_device'] or '—'})")
            widgets.table_cell(table, i, 2, services.fmt_size(t["size_bytes"]))
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(int(t["progress"] or 0))
            bar.setTextVisible(False)
            bar.setFixedWidth(105)
            bar.setStyleSheet("QProgressBar{background:#E4EDF8; border:0; border-radius:4px; min-height:6px; max-height:6px;}"
                              f"QProgressBar::chunk{{background:{theme.RED if t['status'] == 'Failed' else theme.BLUE}; border-radius:4px;}}")
            pct = QLabel(f"{int(t['progress'] or 0)}%")
            pct.setStyleSheet("font-size: 10px; color: #5F6B7A;")
            bar_wrap = QWidget()
            bl = QVBoxLayout(bar_wrap)
            bl.setContentsMargins(4, 4, 4, 4)
            bl.setSpacing(2)
            bl.addWidget(bar)
            bl.addWidget(pct)
            widgets.table_widget_cell(table, i, 3, bar_wrap)
            widgets.table_cell(table, i, 4, t["speed"] or "—")
            widgets.table_pill(table, i, 5, t["status"])
            widgets.table_cell(table, i, 6, services.fmt_datetime(t["created_at"]))

            actions = QWidget()
            al = QHBoxLayout(actions)
            al.setContentsMargins(0, 0, 0, 0)
            al.setSpacing(2)
            if t["status"] == "Paused":
                al.addWidget(widgets.icon_button("play", "Resume transfer", lambda _=False, tid=t["id"]: self._resume(tid),
                                                 color=theme.BLUE, size=17, button_size=28))
            elif t["status"] in ("Transferring",):
                al.addWidget(widgets.icon_button("pause", "Pause transfer", lambda _=False, tid=t["id"]: self._pause(tid),
                                                 color=theme.BLUE, size=17, button_size=28))
            if t["status"] in ACTIVE_STATUSES:
                al.addWidget(widgets.icon_button("close", "Cancel transfer", lambda _=False, tid=t["id"]: self._cancel(tid),
                                                 color=theme.RED, size=16, button_size=28))
            al.addWidget(widgets.icon_button("info", "View transfer details",
                                             lambda _=False, tid=t["id"]: self.open_detail(tid),
                                             color=theme.BLUE, size=17, button_size=28))
            al.addStretch()
            table.setCellWidget(i, 7, actions)
            table.setRowHeight(i, 48)
        if not rows:
            cw = QWidget()
            cl = QVBoxLayout(cw)
            cl.setContentsMargins(0, 0, 0, 0)
            cl.addWidget(empty_state("swap", "No transfers yet",
                                     "Use New File Transfer to send files to a trusted Bluetooth computer."))
            card.add(cw)
        else:
            table.setMinimumHeight(48 * len(rows) + 46)
            table.cellDoubleClicked.connect(lambda r, c: self._row_detail(r, rows))
            card.add(table)
        self.body.addWidget(card)
        self.body.addStretch()

    def _row_detail(self, row: int, rows: list[dict]):
        if 0 <= row < len(rows):
            self.open_detail(rows[row]["id"])

    def open_detail(self, tid: int):
        dlg = TransferDetailDialog(self.shell, tid, self)
        dlg.exec()
        self.refresh()
        self.shell.refresh_badges()

    def _not_live(self, action: str) -> None:
        self.status_banner.set_message(
            f"{action} is only available while a live transfer session is attached. "
            "This sample record has no active Bluetooth session.", "warning")

    def _pause(self, tid: int):
        if not self.shell.bt.is_live(tid):
            self._not_live("Pause")
            return
        self.shell.bt.pause_transfer(tid)
        self.status_banner.set_message("Pause requested. The sender stops sending chunks until you resume.", "info")

    def _resume(self, tid: int):
        if not self.shell.bt.is_live(tid):
            self._not_live("Resume")
            return
        self.shell.bt.resume_transfer(tid)
        self.status_banner.set_message("Resume requested. The transfer continues from where it paused.", "info")

    def _cancel(self, tid: int):
        self.shell.bt.cancel_transfer(tid)
        self.status_banner.set_message("Transfer cancelled. No further data will be sent.", "warning")
        self.refresh()
