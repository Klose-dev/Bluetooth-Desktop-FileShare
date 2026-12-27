"""Bluetooth Desktop FileShare — desktop entry point.

Run with:  python main.py
"""
from __future__ import annotations

import sys


def main() -> int:
    from PySide6.QtWidgets import QApplication

    from fileshare import __version__, theme
    from fileshare.db import get_db
    from fileshare.shell import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("Bluetooth Desktop FileShare")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("FileShare")

    theme.apply_theme(app)

    db = get_db()
    db.init(seed=True)

    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
