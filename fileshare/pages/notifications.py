"""Notifications & Alerts centre."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from .. import services, theme, widgets
from ..db import get_db
from ..widgets import Banner, Card, Pill, ScrollablePage, empty_state, page_header

CATEGORIES = ["All Categories", "Security Alert", "File Transfer", "New Message", "Bluetooth Connection",
              "Device Admission", "Administrator Approval"]

CATEGORY_ICONS = {
    "Security Alert": ("warning", "#FFF4DB", theme.AMBER),
    "File Transfer": ("swap", "#EAF4FF", theme.BLUE),
    "New Message": ("chat", "#EAF4FF", theme.BLUE),
    "Bluetooth Connection": ("bluetooth", "#E4F7EA", theme.GREEN),
    "Device Admission": ("devices", "#EAF4FF", theme.BLUE),
    "Administrator Approval": ("gavel", "#EDE9FE", theme.PURPLE),
}


class NotificationsPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self.category = "All Categories"
        self.status_filter = "all"

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        user = shell.user
        db = get_db()

        mark_btn = widgets.make_button("Mark All as Read", "check", "secondary", on_click=self.mark_all_read,
                                       icon_color=theme.BLUE)
        self.body.addWidget(page_header(
            "Notifications & Alerts",
            f"Chronological history of recorded application notifications and security alerts on {services.local_device_name()}.",
            [mark_btn],
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)

        rows = db.query("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC", (user["id"],))
        unread = sum(1 for r in rows if not r["read"])
        all_cats = ["All Categories"] + [c for c in CATEGORIES[1:] if any(r["category"] == c for r in rows)]
        controls = QHBoxLayout()
        controls.setSpacing(10)
        tabs = widgets.FilterTabs([("all", f"All ({len(rows)})"), ("unread", f"Unread ({unread})"),
                                   ("read", "Read")], self.status_filter)
        tabs.changed.connect(self._set_status_filter)
        self.tabs = tabs
        controls.addWidget(tabs, 1)
        if unread:
            controls.addWidget(Pill(f"{unread} unread", "info", "notifications"))
        combo = QComboBox()
        combo.addItems(all_cats)
        if self.category not in all_cats:
            self.category = "All Categories"
        combo.setCurrentText(self.category)
        combo.setMinimumWidth(190)
        combo.currentTextChanged.connect(self._set_category)
        controls.addWidget(combo)
        self.body.addLayout(controls)

        filtered = []
        for r in rows:
            if self.category != "All Categories" and r["category"] != self.category:
                continue
            if self.status_filter == "unread" and r["read"]:
                continue
            if self.status_filter == "read" and not r["read"]:
                continue
            filtered.append(r)

        card = Card("Notification History",
                    f"Showing {len(filtered)} of {len(rows)} recorded notification(s). Click a notification to mark it read.")
        if not filtered:
            card.add(empty_state("notifications", "No notifications to show",
                                 "Adjust the category or read-state filter, or check back after a transfer or message arrives."))
        for n in filtered:
            card.add(self._notification_row(n))
        self.body.addWidget(card)
        self.body.addStretch()

    def _notification_row(self, n: dict) -> QWidget:
        row = QFrame()
        row.setObjectName("listRow")
        is_unread = not n["read"]
        if is_unread:
            row.setStyleSheet("QFrame#listRow { background: #F4F9FF; border: 1px solid #BBDCFF; border-radius: 10px; }")
        row.setCursor(Qt.PointingHandCursor)
        icon_name, icon_bg, icon_color = CATEGORY_ICONS.get(n["category"], ("info", "#EAF4FF", theme.BLUE))
        lay = QHBoxLayout(row)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(11)
        tile = QLabel()
        tile.setFixedSize(34, 34)
        tile.setAlignment(Qt.AlignCenter)
        tile.setPixmap(theme.icon_pixmap(icon_name, icon_color, 18))
        tile.setStyleSheet(f"background: {icon_bg}; border-radius: 9px;")
        lay.addWidget(tile, 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        top = QHBoxLayout()
        top.setSpacing(7)
        title = QLabel(n["title"])
        title.setStyleSheet(f"font-weight: {700 if is_unread else 600}; font-size: 12px; color: {theme.TEXT};")
        title.setWordWrap(True)
        top.addWidget(title, 1)
        if is_unread:
            dot = QLabel()
            dot.setFixedSize(8, 8)
            dot.setStyleSheet(f"background: {theme.BLUE}; border-radius: 4px;")
            top.addWidget(dot, 0, Qt.AlignTop)
        col.addLayout(top)
        body = QLabel(n.get("body") or "")
        body.setObjectName("muted")
        body.setWordWrap(True)
        col.addWidget(body)
        meta = QHBoxLayout()
        meta.setSpacing(8)
        cat_pill = Pill(n["category"], "info" if n["category"] != "Security Alert" else "warning",
                        "shield" if n["category"] == "Security Alert" else None)
        meta.addWidget(cat_pill)
        when = QLabel(services.time_ago(n["created_at"]) + " · " + services.fmt_datetime(n["created_at"]))
        when.setObjectName("mutedSmall")
        meta.addWidget(when)
        meta.addStretch()
        col.addLayout(meta)
        lay.addLayout(col, 1)
        if is_unread:
            btn = widgets.link_button("Mark Read", lambda _=False, nid=n["id"]: self.mark_read(nid))
            lay.addWidget(btn, 0, Qt.AlignTop)
        row.mousePressEvent = lambda _e, nid=n["id"], r=n["read"]: self._row_clicked(nid, r)
        return row

    def _row_clicked(self, nid: int, is_read: int):
        if is_read:
            return
        self.mark_read(nid)

    def _set_status_filter(self, key: str):
        self.status_filter = key
        self.refresh()

    def _set_category(self, text: str):
        self.category = text
        self.refresh()

    def mark_read(self, nid: int):
        uid = self.shell.user["id"]
        get_db().execute("UPDATE notifications SET read=1 WHERE id=? AND user_id=?", (nid, uid))
        self.shell.refresh_badges()
        self.refresh()

    def mark_all_read(self):
        uid = self.shell.user["id"]
        get_db().execute("UPDATE notifications SET read=1 WHERE user_id=? AND read=0", (uid,))
        self.shell.refresh_badges()
        self.refresh()
        if hasattr(self, "status_banner"):
            self.status_banner.set_message("All notifications were marked as read.", "success")
