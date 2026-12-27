"""Reusable Qt widgets matching the Bluetooth Desktop FileShare design system."""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt, QThread, Signal
from PySide6.QtGui import QColor, QIcon
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QPushButton, QScrollArea, QSizePolicy, QTableWidget, QTableWidgetItem, QVBoxLayout,
    QWidget,
)

from . import theme
from .theme import (AMBER, AMBER_BG, BLUE, BLUE_SOFT, BORDER, BORDER_SOFT, CARD, GREEN,
                    GREEN_BG, MUTED, MUTED_LIGHT, NAVY, RED, RED_BG, TEXT)

BUTTON_ICON_COLORS = {"primary": "#FFFFFF", "dangerButton": RED}

TONE_COLORS = {
    "success": GREEN, "warning": AMBER, "danger": RED, "info": BLUE,
    "neutral": MUTED, "purple": "#6D28D9",
}


def clear_layout(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        w = item.widget()
        if w is not None:
            # Detach immediately so stale widgets never linger (deleteLater only runs
            # on the next event-loop turn and would leave a ghost child visible).
            w.hide()
            w.setParent(None)
            w.deleteLater()
        else:
            child = item.layout()
            if child is not None:
                clear_layout(child)
                child.deleteLater()


def repolish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


# ------------------------------------------------------------------ buttons
def make_button(text: str, icon_name: str | None = None, kind: str = "primary",
                on_click=None, icon_color: str | None = None, tooltip: str | None = None) -> QPushButton:
    btn = QPushButton(text)
    btn.setObjectName(kind)
    btn.setCursor(Qt.PointingHandCursor)
    if icon_name:
        color = icon_color or BUTTON_ICON_COLORS.get(kind, BLUE if kind in ("linkButton", "softPrimary") else TEXT)
        btn.setIcon(theme.icon(icon_name, color, 16))
        btn.setIconSize(QSize(16, 16))
    if on_click:
        btn.clicked.connect(on_click)
    if tooltip:
        btn.setToolTip(tooltip)
    return btn


def icon_button(icon_name: str, tooltip: str = "", on_click=None, color: str = MUTED,
                size: int = 19, button_size: int = 32) -> QPushButton:
    btn = QPushButton()
    btn.setObjectName("iconButton")
    btn.setIcon(theme.icon(icon_name, color, size))
    btn.setIconSize(QSize(size, size))
    btn.setFixedSize(button_size, button_size)
    btn.setCursor(Qt.PointingHandCursor)
    if tooltip:
        btn.setToolTip(tooltip)
    if on_click:
        btn.clicked.connect(on_click)
    return btn


def link_button(text: str, on_click=None) -> QPushButton:
    btn = QPushButton(text)
    btn.setObjectName("linkButton")
    btn.setCursor(Qt.PointingHandCursor)
    if on_click:
        btn.clicked.connect(on_click)
    return btn


# --------------------------------------------------------------------- pill
class Pill(QFrame):
    def __init__(self, text: str = "", tone: str = "success", icon_name: str | None = None,
                 parent=None):
        super().__init__(parent)
        self.setObjectName("pill")
        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(8, 3, 8, 3)
        self._layout.setSpacing(4)
        self._icon = QLabel()
        self._icon.setStyleSheet("background: transparent;")
        self._icon.setFixedSize(13, 13)
        self._label = QLabel(text)
        self._label.setObjectName("pillText")
        self._icon_name = icon_name
        self._layout.addWidget(self._icon)
        self._layout.addWidget(self._label)
        self._icon.setVisible(bool(icon_name))
        self.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed)
        self.set_tone(tone)
        self.set_text(text)

    def set_text(self, text: str) -> None:
        self._label.setText(text)

    def set_tone(self, tone: str) -> None:
        self.setProperty("tone", tone)
        repolish(self)
        if self._icon_name:
            color = TONE_COLORS.get(tone, MUTED)
            self._icon.setPixmap(theme.icon_pixmap(self._icon_name, color, 13))

    def set_status(self, text: str, tone: str, icon_name: str | None = None) -> None:
        if icon_name is not None:
            self._icon_name = icon_name
            self._icon.setVisible(bool(icon_name))
        self.set_text(text)
        self.set_tone(tone)
        if icon_name:
            self._icon.setPixmap(theme.icon_pixmap(icon_name, TONE_COLORS.get(tone, MUTED), 13))


def status_tone(status: str) -> tuple[str, str | None]:
    s = (status or "").lower()
    if s in ("completed", "active", "connected", "approved", "delivered", "success", "trusted", "available", "reachable"):
        return "success", "check_circle"
    if s in ("waiting for acceptance", "pending", "pending first approval", "pending second approval",
             "pending admission", "paused", "unverified", "queued", "not connected"):
        return "warning", "schedule"
    if s in ("failed", "rejected", "suspended", "cancelled", "untrusted", "quarantined", "threat detected — blocked and quarantined", "blocked"):
        return "danger", "error" if s in ("failed", "rejected", "suspended") else "warning"
    if s in ("transferring", "connecting", "online", "enabled", "verified"):
        return "info", "sync" if s in ("transferring", "connecting") else "check_circle"
    if s in ("offline", "disabled", "inactive", "not applicable"):
        return "neutral", None
    return "neutral", None


# --------------------------------------------------------------------- card
class Card(QFrame):
    def __init__(self, title: str | None = None, subtitle: str | None = None,
                 icon_name: str | None = None, right_widget: QWidget | None = None,
                 margins=(20, 18, 20, 18), spacing: int = 10, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(*margins)
        outer.setSpacing(spacing)
        if title:
            head = QHBoxLayout()
            head.setSpacing(8)
            if icon_name:
                head.addWidget(theme.icon_label(icon_name, BLUE, 18))
            title_col = QVBoxLayout()
            title_col.setSpacing(2)
            t = QLabel(title)
            t.setObjectName("cardTitle")
            t.setWordWrap(True)
            title_col.addWidget(t)
            if subtitle:
                s = QLabel(subtitle)
                s.setObjectName("cardSubtitle")
                s.setWordWrap(True)
                title_col.addWidget(s)
            head.addLayout(title_col, 1)
            if right_widget is not None:
                head.addWidget(right_widget, 0, Qt.AlignTop)
            outer.addLayout(head)
        self.outer = outer
        self.body = outer

    def add(self, widget: QWidget, stretch: int = 0):
        self.body.addWidget(widget, stretch)
        return widget

    def add_layout(self, layout, stretch: int = 0):
        self.body.addLayout(layout, stretch)
        return layout

    def add_text(self, text: str, object_name: str = "muted", wrap: bool = True) -> QLabel:
        label = QLabel(text)
        label.setObjectName(object_name)
        label.setWordWrap(wrap)
        self.body.addWidget(label)
        return label

    def add_divider(self) -> QFrame:
        line = QFrame()
        line.setObjectName("divider")
        line.setFixedHeight(1)
        self.body.addWidget(line)
        return line


class StatTile(QFrame):
    def __init__(self, title: str, value: str, note: str = "", icon_name: str = "dashboard",
                 icon_bg: str = BLUE_SOFT, icon_color: str = BLUE, parent=None):
        super().__init__(parent)
        self.setObjectName("statTile")
        row = QHBoxLayout(self)
        row.setContentsMargins(18, 16, 18, 16)
        row.setSpacing(12)
        col = QVBoxLayout()
        col.setSpacing(3)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("metricLabel")
        col.addWidget(self.title_label)
        self.value_label = QLabel(str(value))
        self.value_label.setObjectName("metricValue")
        col.addWidget(self.value_label)
        self.note_label = QLabel(note)
        self.note_label.setObjectName("metricNote")
        self.note_label.setWordWrap(True)
        col.addWidget(self.note_label)
        row.addLayout(col, 1)
        if icon_name:
            badge = QLabel()
            badge.setFixedSize(38, 38)
            badge.setAlignment(Qt.AlignCenter)
            badge.setPixmap(theme.icon_pixmap(icon_name, icon_color, 19))
            badge.setStyleSheet(f"background: {icon_bg}; border-radius: 10px;")
            row.addWidget(badge, 0, Qt.AlignTop)

    def set_value(self, value, note: str | None = None) -> None:
        self.value_label.setText(str(value))
        if note is not None:
            self.note_label.setText(note)


# ------------------------------------------------------------------ banner
class Banner(QFrame):
    def __init__(self, text: str = "", tone: str = "info", icon_name: str | None = None,
                 closable: bool = True, on_close=None, parent=None):
        super().__init__(parent)
        self.setObjectName("banner")
        self._tone = tone
        self._closable = closable
        self._on_close = on_close
        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(12, 9, 10, 9)
        self._layout.setSpacing(9)
        self._icon = QLabel()
        self._icon.setFixedSize(17, 17)
        self._icon.setStyleSheet("background: transparent;")
        self._layout.addWidget(self._icon, 0, Qt.AlignTop)
        self._label = QLabel(text)
        self._label.setObjectName("bannerText")
        self._label.setWordWrap(True)
        self._label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self._layout.addWidget(self._label, 1)
        self._close_btn = None
        if closable:
            self._close_btn = icon_button("close", "Dismiss", self._dismiss, color=MUTED, size=14, button_size=24)
            self._layout.addWidget(self._close_btn, 0, Qt.AlignTop)
        self.set_tone(tone)
        if not text:
            self.hide()

    def _dismiss(self):
        self.hide()
        if self._on_close:
            self._on_close()

    def set_tone(self, tone: str):
        self._tone = tone
        self.setProperty("tone", tone)
        repolish(self)
        icon_name = {"info": "info", "success": "check_circle", "warning": "warning", "danger": "error",
                     "neutral": "info"}.get(tone, "info")
        self._icon.setPixmap(theme.icon_pixmap(icon_name, TONE_COLORS.get(tone, BLUE), 17))

    def set_message(self, text: str, tone: str | None = None):
        self._label.setText(text)
        if tone:
            self.set_tone(tone)
        self.setVisible(bool(text))


# ------------------------------------------------------------------- avatar
class Avatar(QLabel):
    def __init__(self, name: str, size: int = 36, dark: bool = False, parent=None):
        super().__init__(parent)
        self._size = size
        self.setFixedSize(size, size)
        self.setAlignment(Qt.AlignCenter)
        self.setObjectName("avatarNavy" if dark else "avatar")
        self.setText(_initials(name))
        radius = size // 2
        if dark:
            self.setStyleSheet(f"background: {NAVY}; color: white; border-radius: {radius}px; font-weight: 700; font-size: {max(10, size // 3)}px;")
        else:
            self.setStyleSheet(f"background: {BLUE_SOFT}; color: #005FAA; border-radius: {radius}px; font-weight: 700; font-size: {max(10, size // 3)}px;")


def _initials(name: str) -> str:
    parts = [p for p in (name or "").replace("-", " ").split() if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


# -------------------------------------------------------------- page header
def page_header(title: str, subtitle: str = "", actions: list[QWidget] | None = None) -> QWidget:
    w = QWidget()
    row = QHBoxLayout(w)
    row.setContentsMargins(0, 0, 0, 0)
    row.setSpacing(12)
    col = QVBoxLayout()
    col.setSpacing(4)
    t = QLabel(title)
    t.setObjectName("pageTitle")
    col.addWidget(t)
    if subtitle:
        s = QLabel(subtitle)
        s.setObjectName("pageSubtitle")
        s.setWordWrap(True)
        col.addWidget(s)
    row.addLayout(col, 1)
    if actions:
        for action in actions:
            if action is not None:
                row.addWidget(action, 0, Qt.AlignTop)
    return w


# ------------------------------------------------------------- search box
class SearchBox(QLineEdit):
    def __init__(self, placeholder: str = "Search…", parent=None):
        super().__init__(parent)
        self.setPlaceholderText(placeholder)
        self.setClearButtonEnabled(True)
        self.addAction(theme.icon("search", MUTED_LIGHT, 16), QLineEdit.LeadingPosition)
        self.setMinimumWidth(220)


# ------------------------------------------------------------- filter tabs
class FilterTabs(QWidget):
    changed = Signal(str)

    def __init__(self, tabs: list[tuple[str, str]] | None = None, active: str | None = None, parent=None):
        super().__init__(parent)
        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(4)
        self._buttons: dict[str, QPushButton] = {}
        self._active = active
        if tabs:
            self.set_tabs(tabs, active)

    def set_tabs(self, tabs: list[tuple[str, str]], active: str | None = None) -> None:
        while self._layout.count():
            item = self._layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self._buttons.clear()
        for key, label in tabs:
            b = QPushButton(label)
            b.setObjectName("filterTab")
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda checked=False, k=key: self.set_active(k, emit=True))
            self._layout.addWidget(b)
            self._buttons[key] = b
        self._layout.addStretch()
        self._active = active if active in self._buttons else (tabs[0][0] if tabs else None)
        self._sync()

    def _sync(self):
        for k, b in self._buttons.items():
            b.setProperty("active", k == self._active)
            repolish(b)

    def set_active(self, key: str, emit: bool = False) -> None:
        if key not in self._buttons:
            return
        self._active = key
        self._sync()
        if emit:
            self.changed.emit(key)

    def current(self) -> str | None:
        return self._active

    def set_label(self, key: str, label: str) -> None:
        if key in self._buttons:
            self._buttons[key].setText(label)


# ------------------------------------------------------------------ tables
def make_table(headers: list[str], column_widths: dict[int, int] | None = None,
               stretch_col: int | None = None, row_height: int = 44) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(row_height)
    table.setEditTriggers(QAbstractItemView.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectRows)
    table.setSelectionMode(QAbstractItemView.SingleSelection)
    table.setShowGrid(False)
    table.setAlternatingRowColors(False)
    table.setFocusPolicy(Qt.NoFocus)
    table.setWordWrap(False)
    table.setIconSize(QSize(16, 16))
    header = table.horizontalHeader()
    header.setHighlightSections(False)
    header.setMinimumSectionSize(48)
    if column_widths:
        header.setSectionResizeMode(QHeaderView.Interactive)
        for col, width in column_widths.items():
            table.setColumnWidth(col, width)
        if stretch_col is not None:
            header.setSectionResizeMode(stretch_col, QHeaderView.Stretch)
        else:
            header.setSectionResizeMode(0, QHeaderView.Stretch)
    else:
        header.setSectionResizeMode(QHeaderView.Stretch)
    table.setMinimumHeight(120)
    return table


def clear_table(table: QTableWidget) -> None:
    table.setRowCount(0)


def table_cell(table: QTableWidget, row: int, col: int, text, color: str | None = None,
               bold: bool = False, align=Qt.AlignVCenter | Qt.AlignLeft, tooltip: str | None = None) -> QTableWidgetItem:
    item = QTableWidgetItem(str(text))
    item.setTextAlignment(align)
    if color:
        from PySide6.QtGui import QColor
        item.setForeground(QColor(color))
    if bold:
        f = item.font()
        f.setBold(True)
        item.setFont(f)
    if tooltip:
        item.setToolTip(tooltip)
    table.setItem(row, col, item)
    return item


def table_widget_cell(table: QTableWidget, row: int, col: int, widget: QWidget, align=Qt.AlignVCenter | Qt.AlignLeft) -> None:
    wrapper = QWidget()
    wrapper.setStyleSheet("background: transparent;")
    lay = QHBoxLayout(wrapper)
    lay.setContentsMargins(6, 0, 6, 0)
    lay.setSpacing(6)
    if align & Qt.AlignRight:
        lay.addStretch()
    lay.addWidget(widget)
    if not (align & Qt.AlignRight):
        lay.addStretch()
    table.setCellWidget(row, col, wrapper)


def table_pill(table: QTableWidget, row: int, col: int, text: str, tone: str | None = None,
               icon_name: str | None = None) -> None:
    if tone is None:
        tone, icon_name = status_tone(text)
    table_widget_cell(table, row, col, Pill(text, tone, icon_name), Qt.AlignVCenter | Qt.AlignLeft)


# --------------------------------------------------------- scrollable page
class ScrollablePage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        self.inner = QWidget()
        self.body = QVBoxLayout(self.inner)
        self.body.setContentsMargins(0, 0, 4, 8)
        self.body.setSpacing(16)
        self.scroll.setWidget(self.inner)
        outer.addWidget(self.scroll)

    def clear(self) -> None:
        clear_layout(self.body)

    def refresh(self) -> None:  # overridden by pages
        pass


def empty_state(icon_name: str, title: str, subtitle: str = "") -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(16, 28, 16, 28)
    lay.setSpacing(6)
    lay.setAlignment(Qt.AlignCenter)
    ic = QLabel()
    ic.setPixmap(theme.icon_pixmap(icon_name, "#A9B6C8", 34))
    ic.setAlignment(Qt.AlignCenter)
    lay.addWidget(ic, 0, Qt.AlignCenter)
    t = QLabel(title)
    t.setObjectName("emptyTitle")
    t.setAlignment(Qt.AlignCenter)
    lay.addWidget(t)
    if subtitle:
        s = QLabel(subtitle)
        s.setObjectName("muted")
        s.setAlignment(Qt.AlignCenter)
        s.setWordWrap(True)
        lay.addWidget(s)
    return w


def divider() -> QFrame:
    line = QFrame()
    line.setObjectName("divider")
    line.setFixedHeight(1)
    return line


def info_row(label: str, value: str, value_color: str | None = None) -> QWidget:
    w = QWidget()
    row = QHBoxLayout(w)
    row.setContentsMargins(0, 2, 0, 2)
    row.setSpacing(10)
    l = QLabel(label)
    l.setObjectName("muted")
    l.setFixedWidth(160)
    row.addWidget(l)
    v = QLabel(value)
    v.setWordWrap(True)
    v.setTextInteractionFlags(Qt.TextSelectableByMouse)
    if value_color:
        v.setStyleSheet(f"color: {value_color}; font-weight: 600;")
    row.addWidget(v, 1)
    return w


def form_field(label: str, widget: QWidget, hint: str = "") -> tuple[QWidget, QLabel]:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(5)
    l = QLabel(label)
    l.setObjectName("fieldLabel")
    lay.addWidget(l)
    lay.addWidget(widget)
    err = QLabel("")
    err.setObjectName("fieldError")
    err.setVisible(False)
    lay.addWidget(err)
    if hint:
        h = QLabel(hint)
        h.setObjectName("fieldHint")
        h.setWordWrap(True)
        lay.addWidget(h)
    return w, err


# ---------------------------------------------------------------- async
class _Worker(QThread):
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self):
        try:
            result = self.fn()
            self.done.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


_active_workers: set[_Worker] = set()


def run_async(fn, on_done=None, on_error=None) -> _Worker:
    worker = _Worker(fn)
    _active_workers.add(worker)

    def cleanup():
        _active_workers.discard(worker)

    if on_done:
        worker.done.connect(on_done)
    if on_error:
        worker.failed.connect(on_error)
    worker.finished.connect(cleanup)
    worker.start()
    return worker


def combo(items: list[str], current: str | None = None) -> QComboBox:
    box = QComboBox()
    box.addItems(items)
    if current:
        idx = box.findText(current)
        if idx >= 0:
            box.setCurrentIndex(idx)
    return box


def section_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("sectionTitle")
    return label
