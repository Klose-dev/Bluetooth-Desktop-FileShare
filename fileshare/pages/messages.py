"""Private messaging over Bluetooth with offline queuing."""
from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QLineEdit, QMenu, QPlainTextEdit, QPushButton,
    QScrollArea, QSizePolicy, QVBoxLayout, QWidget,
)

from .. import services, theme, widgets
from ..db import get_db, now_str
from ..widgets import Avatar, Banner, Pill, SearchBox, empty_state, page_header


class MessagesPage(QWidget):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.selected_peer_id: int | None = None
        self.selected_conversation_id: int | None = None
        self.filter_text = ""
        self.list_filter = "all"

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(14)

        self.header_holder = QVBoxLayout()
        root.addLayout(self.header_holder)

        self.status_banner = Banner("", "info", closable=True)
        root.addWidget(self.status_banner)

        split = QHBoxLayout()
        split.setSpacing(16)
        root.addLayout(split, 1)

        # ------------------------------------------------ conversation column
        left = QFrame()
        left.setObjectName("card")
        left.setFixedWidth(320)
        ll = QVBoxLayout(left)
        ll.setContentsMargins(14, 14, 14, 14)
        ll.setSpacing(10)
        top = QHBoxLayout()
        self.search = SearchBox("Search conversations…")
        self.search.textChanged.connect(self._on_search)
        top.addWidget(self.search, 1)
        ll.addLayout(top)
        self.tabs = widgets.FilterTabs([("all", "All"), ("direct", "Direct"), ("queued", "Queued")], "all")
        self.tabs.changed.connect(self._on_filter)
        ll.addWidget(self.tabs)
        self.list_scroll = QScrollArea()
        self.list_scroll.setWidgetResizable(True)
        self.list_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list_scroll.setFrameShape(QFrame.NoFrame)
        self.list_inner = QWidget()
        self.list_layout = QVBoxLayout(self.list_inner)
        self.list_layout.setContentsMargins(0, 0, 0, 0)
        self.list_layout.setSpacing(6)
        self.list_scroll.setWidget(self.list_inner)
        ll.addWidget(self.list_scroll, 1)
        split.addWidget(left)

        # ------------------------------------------------------ thread panel
        self.right = QFrame()
        self.right.setObjectName("card")
        self.right_layout = QVBoxLayout(self.right)
        self.right_layout.setContentsMargins(0, 0, 0, 0)
        self.right_layout.setSpacing(0)
        split.addWidget(self.right, 1)

        self._build_empty_thread()

    # ------------------------------------------------------------- helpers
    def _on_search(self, text: str):
        self.filter_text = text.strip().lower()
        self._build_list()

    def _on_filter(self, key: str):
        self.list_filter = key
        self._build_list()

    def refresh(self) -> None:
        widgets.clear_layout(self.header_holder)
        new_btn = widgets.make_button("New Message", "chat", "primary", on_click=self.open_new_menu)
        self.header_holder.addWidget(page_header(
            "Messages",
            "Private conversations carried directly over Bluetooth. Message contents are excluded from audit logs.",
            [new_btn],
        ))
        # Validate selected peer.
        if self.selected_peer_id is not None:
            exists = get_db().one("SELECT id FROM devices WHERE id=?", (self.selected_peer_id,))
            if not exists:
                self.selected_peer_id = None
        if self.selected_conversation_id is not None and not services.conversation_by_id(
                self.shell.user["id"], self.selected_conversation_id):
            self.selected_conversation_id = None
        self._build_list()
        self._build_thread()

    def _conversations(self) -> list[dict]:
        return services.conversations(self.shell.user["id"])

    def _build_list(self) -> None:
        widgets.clear_layout(self.list_layout)
        convs = self._conversations()
        shown = 0
        for conv in convs:
            if self.filter_text:
                hay = f"{conv.get('peer_name', '')} {conv.get('body', '')} {(conv.get('device') or {}).get('name', '')}".lower()
                if self.filter_text not in hay:
                    continue
            if self.list_filter == "direct" and conv.get("kind") == "transfer":
                continue
            if self.list_filter == "queued" and not conv.get("queued"):
                continue
            shown += 1
            self.list_layout.addWidget(self._conversation_row(conv))
        if shown == 0:
            self.list_layout.addWidget(empty_state(
                "chat", "No conversations yet",
                "Start a private conversation with a trusted Bluetooth contact using New Message.",
            ))
        self.list_layout.addStretch()

    def _conversation_row(self, conv: dict) -> QWidget:
        selected = conv.get("conversation_id") == self.selected_conversation_id
        row = QFrame()
        row.setObjectName("listRow")
        row.setProperty("selected", "true" if selected else "false")
        row.setProperty("clickable", "true")
        row.setCursor(Qt.PointingHandCursor)
        row.mousePressEvent = lambda _e, cid=conv.get("conversation_id"): self._select_conversation(cid)
        lay = QHBoxLayout(row)
        lay.setContentsMargins(10, 9, 10, 9)
        lay.setSpacing(10)
        lay.addWidget(Avatar(conv.get("peer_name") or "?", 34), 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        top = QHBoxLayout()
        name = QLabel(("Transfer · " if conv.get("kind") == "transfer" else "") + (conv.get("peer_name") or "Unknown contact"))
        name.setStyleSheet("font-weight: 700; font-size: 12px;")
        top.addWidget(name, 1)
        time_lbl = QLabel(services.fmt_short_time(conv.get("created_at") or ""))
        time_lbl.setObjectName("mutedSmall")
        top.addWidget(time_lbl, 0, Qt.AlignRight)
        col.addLayout(top)
        preview_text = (conv.get("body") or "").replace("\n", " ")
        if len(preview_text) > 44:
            preview_text = preview_text[:44] + "…"
        preview = QLabel(("You: " if conv.get("direction") == "out" else "") + preview_text)
        preview.setObjectName("muted")
        preview.setWordWrap(False)
        preview.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        col.addWidget(preview)
        meta = QHBoxLayout()
        meta.setSpacing(5)
        dev = conv.get("device") or {}
        if conv.get("queued"):
            meta.addWidget(Pill(f"{conv['queued']} queued", "warning", "schedule"))
        elif dev and not dev.get("online"):
            meta.addWidget(Pill("Offline", "neutral"))
        if conv.get("unread"):
            badge = QLabel(str(conv["unread"]))
            badge.setStyleSheet(
                f"background: {theme.BLUE}; color: white; border-radius: 8px; font-size: 10px; "
                "font-weight: 700; padding: 1px 6px;"
            )
            meta.addWidget(badge)
        meta.addStretch()
        col.addLayout(meta)
        lay.addLayout(col, 1)
        return row

    def _select_peer(self, peer_id: int | None):
        if peer_id is None:
            return
        self.selected_peer_id = int(peer_id)
        self.selected_conversation_id = services.get_or_create_conversation(self.shell.user["id"], self.selected_peer_id)
        services.mark_conversation_id_read(self.shell.user["id"], self.selected_conversation_id)
        self.shell.refresh_badges()
        self._build_list()
        self._build_thread()

    def open_conversation(self, conversation_id: int):
        self._select_conversation(conversation_id)

    def _select_conversation(self, conversation_id: int):
        conv = services.conversation_by_id(self.shell.user["id"], int(conversation_id))
        if not conv:
            return
        self.selected_conversation_id = int(conversation_id)
        self.selected_peer_id = conv.get("peer_device_id")
        services.mark_conversation_id_read(self.shell.user["id"], int(conversation_id))
        self.shell.refresh_badges()
        self._build_list()
        self._build_thread()

    def open_new_menu(self):
        db = get_db()
        devices = db.query("SELECT * FROM devices WHERE authorized=1 AND trusted=1 ORDER BY online DESC, name ASC")
        menu = QMenu(self)
        if not devices:
            act = menu.addAction("No trusted contacts available yet")
            act.setEnabled(False)
        for dev in devices:
            label = f"{dev['owner_name'] or dev['name']} — {dev['name']}" + ("" if dev.get("online") else " (offline)")
            act = menu.addAction(label)
            act.triggered.connect(lambda _checked=False, did=dev["id"]: self._select_peer(did))
        menu.exec(self.mapToGlobal(self.rect().topLeft()) + self._new_btn_offset())

    def _new_btn_offset(self):
        from PySide6.QtCore import QPoint
        return QPoint(self.width() - 250, 60)

    # --------------------------------------------------------------- thread
    def _build_empty_thread(self) -> None:
        widgets.clear_layout(self.right_layout)
        self.right_layout.addWidget(empty_state(
            "chat", "Select a conversation",
            "Choose a contact on the left, or start a new private message with a trusted Bluetooth device.",
        ))

    def _build_thread(self) -> None:
        widgets.clear_layout(self.right_layout)
        if self.selected_conversation_id is None:
            self._build_empty_thread()
            return
        db = get_db()
        uid = self.shell.user["id"]
        conv = services.conversation_by_id(uid, self.selected_conversation_id)
        if not conv:
            self._build_empty_thread()
            return
        dev = db.one("SELECT * FROM devices WHERE id=?", (conv.get("peer_device_id"),)) if conv.get("peer_device_id") else None
        if not dev and conv.get("kind") == "transfer":
            transfer = db.one("SELECT * FROM transfers WHERE id=? AND user_id=?", (conv.get("transfer_id"), uid))
            if transfer:
                dev = {"id": None, "name": transfer.get("peer_device") or "Remote computer",
                       "owner_name": transfer.get("peer_name") or "Bluetooth contact", "online": 0,
                       "trusted": 0, "address": transfer.get("peer_address") or ""}
        if not dev:
            self._build_empty_thread()
            return
        services.mark_conversation_id_read(uid, self.selected_conversation_id)
        msgs = services.messages_in_conversation(uid, self.selected_conversation_id)
        online = bool(dev.get("online"))

        # Header
        head = QWidget()
        hl = QHBoxLayout(head)
        hl.setContentsMargins(16, 13, 16, 12)
        hl.setSpacing(11)
        hl.addWidget(Avatar(dev.get("owner_name") or dev["name"], 40))
        col = QVBoxLayout()
        col.setSpacing(1)
        nm = QLabel(("Transfer conversation · " if conv.get("kind") == "transfer" else "") + (dev.get("owner_name") or dev["name"]))
        nm.setStyleSheet("font-size: 14px; font-weight: 700;")
        col.addWidget(nm)
        sub = QLabel(("Reachable via Bluetooth" if online else "Offline — new messages queue locally")
                     + f" · {dev['name']}")
        sub.setObjectName("muted")
        col.addWidget(sub)
        hl.addLayout(col, 1)
        hl.addWidget(Pill("Private", "info", "lock"))
        hl.addWidget(Pill("Trusted", "success", "verified_user") if dev.get("trusted")
                      else Pill("Unverified", "warning", "warning"))
        self.right_layout.addWidget(head)
        div = QFrame()
        div.setObjectName("divider")
        div.setFixedHeight(1)
        self.right_layout.addWidget(div)

        note = QLabel("This view shows only this account's conversations. Message text is excluded from audit logs.")
        note.setObjectName("mutedSmall")
        note.setWordWrap(True)
        note.setStyleSheet(f"background: #F7FAFE; color: {theme.MUTED}; padding: 7px 14px; "
                           "border-bottom: 1px solid #E9EFF8; font-size: 11px;")
        self.right_layout.addWidget(note)

        # Message scroll area
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        inner = QWidget()
        il = QVBoxLayout(inner)
        il.setContentsMargins(16, 14, 16, 14)
        il.setSpacing(8)
        if not msgs:
            il.addWidget(empty_state(
                "lock", "No messages yet",
                f"Send an encrypted message to {dev.get('owner_name') or dev['name']} over Bluetooth.",
            ))
        for m in msgs:
            il.addWidget(self._bubble(m))
        il.addStretch()
        scroll.setWidget(inner)
        self.right_layout.addWidget(scroll, 1)

        if not online:
            offline = QLabel("This contact is currently offline. New messages will be encrypted, queued "
                             "locally, and sent automatically when they are reachable over Bluetooth again.")
            offline.setWordWrap(True)
            offline.setStyleSheet(
                "background: #FFF8E7; color: #7A4C08; border-top: 1px solid #F0D08A; "
                "padding: 8px 14px; font-size: 11px; font-weight: 600;"
            )
            self.right_layout.addWidget(offline)

        # Composer
        compose = QWidget()
        cl = QHBoxLayout(compose)
        cl.setContentsMargins(14, 11, 14, 13)
        cl.setSpacing(9)
        self.message_edit = QLineEdit()
        self.message_edit.setPlaceholderText("Write a private message…")
        self.message_edit.setMinimumHeight(40)
        self.message_edit.returnPressed.connect(self.send_message)
        cl.addWidget(self.message_edit, 1)
        self.send_btn = widgets.make_button("Send", "send", "primary", on_click=self.send_message)
        self.send_btn.setMinimumHeight(40)
        cl.addWidget(self.send_btn)
        self.right_layout.addWidget(compose)
        self.message_edit.setFocus()

    def _bubble(self, m: dict) -> QWidget:
        out = m["direction"] == "out"
        wrap = QWidget()
        row = QHBoxLayout(wrap)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        if out:
            row.addStretch(1)
        bubble = QFrame()
        bubble.setObjectName("bubbleOut" if out else "bubbleIn")
        bubble.setMaximumWidth(520)
        bl = QVBoxLayout(bubble)
        bl.setContentsMargins(13, 9, 13, 8)
        bl.setSpacing(4)
        body = QLabel(m["body"])
        body.setObjectName("bubbleTextOut" if out else "bubbleTextIn")
        body.setWordWrap(True)
        body.setTextInteractionFlags(Qt.TextSelectableByMouse)
        bl.addWidget(body)
        meta = QHBoxLayout()
        meta.setSpacing(5)
        stamp = services.fmt_short_time(m.get("created_at") or "")
        if out:
            status = m.get("status") or ""
            lab = f"{stamp} · {'Queued — retries when online' if status == 'Queued' else status}"
            ml = QLabel(lab)
            ml.setObjectName("bubbleMetaOut")
            meta.addWidget(ml)
            meta.addStretch()
        else:
            ml = QLabel(stamp)
            ml.setObjectName("bubbleMetaIn")
            meta.addWidget(ml)
            meta.addStretch()
        bl.addLayout(meta)
        row.addWidget(bubble)
        if not out:
            row.addStretch(1)
        return wrap

    def send_message(self) -> None:
        if self.selected_peer_id is None:
            return
        text = (self.message_edit.text() if hasattr(self, "message_edit") else "").strip()
        if not text:
            self.status_banner.set_message("Type a message before sending.", "warning")
            return
        shell = self.shell
        uid = shell.user["id"]
        db = get_db()
        dev = db.one("SELECT * FROM devices WHERE id=?", (self.selected_peer_id,))
        if not dev:
            self.status_banner.set_message("This contact is no longer available.", "danger")
            return
        address = dev.get("address") or ""
        conv = services.conversation_by_id(uid, self.selected_conversation_id) if self.selected_conversation_id else None
        if not conv or conv.get("kind") != "transfer":
            self.selected_conversation_id = services.get_or_create_conversation(uid, dev["id"])
            conv = services.conversation_by_id(uid, self.selected_conversation_id)
        mid = db.execute(
            "INSERT INTO messages(user_id,peer_device_id,conversation_id,sender_user_id,recipient_user_id,peer_name,peer_address,direction,body,status,read,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, dev["id"], self.selected_conversation_id, uid, conv.get("peer_user_id"),
             dev.get("owner_name") or dev["name"], address, "out", text[:4000], "Queued", 1, now_str()),
        )
        db.execute("UPDATE conversations SET updated_at=? WHERE id=?", (now_str(), self.selected_conversation_id))
        self.message_edit.clear()
        self.status_banner.hide()
        self._build_list()
        self._build_thread()
        if address and shell.bt.available and dev.get("trusted"):
            shell.bt.send_message(mid, address)
            self.status_banner.set_message(
                "Message handed to the Bluetooth transport. It will show Delivered once the remote computer acknowledges it.",
                "info",
            )
        else:
            reason = ("Bluetooth transport is unavailable" if not shell.bt.available
                      else "This device has no Bluetooth address")
            self.status_banner.set_message(
                f"{reason}. The message is queued locally and will be sent when reachable.", "warning")
        QTimer.singleShot(0, lambda: self.message_edit.setFocus() if hasattr(self, "message_edit") else None)
