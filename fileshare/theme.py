"""Design tokens, application stylesheet and vector icons."""
from __future__ import annotations

import os

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication, QLabel

from .config import APP_DIR

# Palette from DESIGN_SYSTEM.md
NAVY = "#071325"
NAVY_CARD = "#101C2E"
NAVY_FIELD = "#0A1728"
NAVY_BORDER = "#25364E"
BG = "#F4F7FC"
CARD = "#FFFFFF"
BORDER = "#DCE4F2"
BORDER_SOFT = "#E9EFF8"
TEXT = "#101C2E"
MUTED = "#5F6B7A"
MUTED_LIGHT = "#8A94A6"
BLUE = "#0078D4"
BLUE_HOVER = "#0068B9"
BLUE_LIGHT = "#3B93F1"
BLUE_SOFT = "#E8F3FF"
SKY = "#A3C9FF"
GREEN = "#15803D"
GREEN_BG = "#DCFCE7"
AMBER = "#B45309"
AMBER_BG = "#FEF3C7"
RED = "#A83639"
RED_BG = "#FFDAD8"
PURPLE = "#6D28D9"
PURPLE_BG = "#EDE9FE"
TEAL = "#0F766E"
TEAL_BG = "#CCFBF1"

FONT = "Segoe UI"

ICON_PATHS: dict[str, str] = {
    "dashboard": "M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z",
    "folder": "M10 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2h-8l-2-2z",
    "folder_open": "M20 6h-8l-2-2H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2zm0 12H4V8h16v10z",
    "folder_zip": "M20 6h-8l-2-2H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2zm-8 2h2v2h-2V8zm0 4h2v2h-2v-2zm0 4h2v2h-2v-2z",
    "chat": "M20 2H4c-1.1 0-1.99.9-1.99 2L2 22l4-4h14c1.1 0 2-.9 2-2V4c0-1.1-.9-2-2-2zM6 9h12v2H6V9zm8 5H6v-2h8v2zm4-6H6V6h12v2z",
    "swap": "M6.99 11L3 15l3.99 4v-3H14v-2H6.99v-3zM21 9l-3.99-4v3H10v2h7.01v3L21 9z",
    "contacts": "M16 11c1.66 0 2.99-1.34 2.99-3S17.66 5 16 5s-3 1.34-3 3 1.34 3 3 3zm-8 0c1.66 0 2.99-1.34 2.99-3S9.66 5 8 5 5 6.34 5 8s1.34 3 3 3zm0 2c-2.33 0-7 1.17-7 3.5V19h14v-2.5c0-2.33-4.67-3.5-7-3.5zm8 0c-.29 0-.62.02-.97.05 1.16.84 1.97 1.97 1.97 3.45V19h6v-2.5c0-2.33-4.67-3.5-7-3.5z",
    "devices": "M20 18c1.1 0 1.99-.9 1.99-2L22 6c0-1.1-.9-2-2-2H4c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2H0v2h24v-2h-4zM4 6h16v10H4V6z",
    "shield": "M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z",
    "shield_check": "M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z",
    "shield_x": "M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm3.5 13.5L14 16l-2-2-2 2-1.5-1.5L10 12.5l-2-2L9.5 9l2 2 2-2 1.5 1.5-2 2 2.5 2z",
    "settings": "M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58c.18-.14.23-.41.12-.61l-1.92-3.32c-.12-.22-.37-.29-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54c-.04-.24-.24-.41-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94l-2.03 1.58c-.18.14-.23.41-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z",
    "help": "M11 18h2v-2h-2v2zm1-16C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 18c-4.41 0-8-3.59-8-8s3.59-8 8-8 8 3.59 8 8-3.59 8-8 8zm0-14c-2.21 0-4 1.79-4 4h2c0-1.1.9-2 2-2s2 .9 2 2c0 2-3 1.75-3 5h2c0-2.25 3-2.5 3-5 0-2.21-1.79-4-4-4z",
    "logout": "M17 7l-1.41 1.41L18.17 11H8v2h10.17l-2.58 2.58L17 17l5-5zM4 5h8V3H4c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h8v-2H4V5z",
    "bluetooth": "M17.71 7.71L12 2h-1v7.59L6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 11 14.41V22h1l5.71-5.71-4.3-4.29 4.3-4.29zM13 5.83l1.88 1.88L13 9.59V5.83zm1.88 10.46L13 18.17v-3.76l1.88 1.88z",
    "network": "M20 18c1.1 0 1.99-.9 1.99-2L22 5c0-1.1-.9-2-2-2H4c-1.1 0-2 .9-2 2v11c0 1.1.9 2 2 2H0v2h24v-2h-4zM4 5h16v11H4V5zm4 4h8v2H8V9zm0 4h5v2H8v-2z",
    "bell": "M12 22c1.1 0 2-.9 2-2h-4c0 1.1.9 2 2 2zm6-6v-5c0-3.07-1.63-5.64-4.5-6.32V4c0-.83-.67-1.5-1.5-1.5s-1.5.67-1.5 1.5v.68C7.64 5.36 6 7.92 6 11v5l-2 2v1h16v-1l-2-2z",
    "upload": "M9 16h6v-6h4l-7-7-7 7h4zm-4 2h14v2H5z",
    "download": "M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z",
    "download_done": "M5 18h14v2H5v-2zm7-16l7 7h-4v4h-6v-4H5l7-7zm-4 8l4 4 4-4",
    "check": "M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z",
    "check_circle": "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z",
    "verified_user": "M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z",
    "warning": "M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z",
    "error": "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z",
    "info": "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-6h2v6zm0-8h-2V7h2v2z",
    "close": "M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z",
    "send": "M2.01 21L23 12 2.01 3 2 10l15 2-15 2z",
    "refresh": "M17.65 6.35C16.2 4.9 14.21 4 12 4c-4.42 0-7.99 3.58-7.99 8s3.57 8 7.99 8c3.73 0 6.84-2.55 7.73-6h-2.08c-.82 2.33-3.04 4-5.65 4-3.31 0-6-2.69-6-6s2.69-6 6-6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z",
    "search": "M15.5 14h-.79l-.28-.27C15.41 12.59 16 11.11 16 9.5 16 5.91 13.09 3 9.5 3S3 5.91 3 9.5 5.91 16 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14z",
    "attach": "M16.5 6v11.5c0 2.21-1.79 4-4 4s-4-1.79-4-4V5c0-1.38 1.12-2.5 2.5-2.5s2.5 1.12 2.5 2.5v10.5c0 .55-.45 1-1 1s-1-.45-1-1V6H10v9.5c0 1.38 1.12 2.5 2.5 2.5s2.5-1.12 2.5-2.5V5c0-2.21-1.79-4-4-4S7 2.79 7 5v12.5c0 3.04 2.46 5.5 5.5 5.5s5.5-2.46 5.5-5.5V6h-1.5z",
    "description": "M14 2H6c-1.1 0-1.99.9-1.99 2L4 20c0 1.1.89 2 1.99 2H18c1.1 0 2-.9 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-5V3.5L18.5 9H13z",
    "lock": "M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z",
    "visibility": "M12 4.5C7 4.5 2.73 7.61 1 12c1.73 4.39 6 7.5 11 7.5s9.27-3.11 11-7.5c-1.73-4.39-6-7.5-11-7.5zM12 17c-2.76 0-5-2.24-5-5s2.24-5 5-5 5 2.24 5 5-2.24 5-5 5zm0-8c-1.66 0-3 1.34-3 3s1.34 3 3 3 3-1.34 3-3-1.34-3-3-3z",
    "visibility_off": "M12 7c2.76 0 5 2.24 5 5 0 .65-.13 1.26-.36 1.83l2.92 2.92c1.51-1.26 2.7-2.89 3.43-4.75-1.73-4.39-6-7.5-11-7.5-1.4 0-2.74.25-3.98.7l2.16 2.16C10.74 7.13 11.35 7 12 7zM2 4.27l2.28 2.28.46.46C3.08 8.3 1.78 10.02 1 12c1.73 4.39 6 7.5 11 7.5 1.55 0 3.03-.3 4.38-.84l.42.42L19.73 22 21 20.73 3.27 3 2 4.27zM7.53 9.8l1.55 1.55c-.05.21-.08.43-.08.65 0 1.66 1.34 3 3 3 .22 0 .44-.03.65-.08l1.55 1.55c-.67.33-1.41.53-2.2.53-2.76 0-5-2.24-5-5 0-.79.2-1.53.53-2.2zm4.31-.78l3.15 3.15.02-.16c0-1.66-1.34-3-3-3l-.17.01z",
    "history": "M13 3c-4.97 0-9 4.03-9 9H1l3.89 3.89.07.14L9 12H6c0-3.87 3.13-7 7-7s7 3.13 7 7-3.13 7-7 7c-1.93 0-3.68-.79-4.94-2.06l-1.42 1.42C8.27 19.99 10.51 21 13 21c4.97 0 9-4.03 9-9s-4.03-9-9-9zm-1 5v5l4.28 2.54.72-1.21-3.5-2.08V8H12z",
    "admin": "M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 6c1.66 0 3 1.34 3 3s-1.34 3-3 3-3-1.34-3-3 1.34-3 3-3zm0 12c-2.5 0-4.71-1.28-6-3.22.03-1.99 4-3.08 6-3.08s5.97 1.09 6 3.08C16.71 17.72 14.5 19 12 19z",
    "security": "M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 10.99h7c-.53 4.12-3.28 7.79-7 8.94V12H5V6.3l7-3.11v8.8z",
    "group": "M16 11c1.66 0 2.99-1.34 2.99-3S17.66 5 16 5s-3 1.34-3 3 1.34 3 3 3zm-8 0c1.66 0 2.99-1.34 2.99-3S9.66 5 8 5 5 6.34 5 8s1.34 3 3 3zm0 2c-2.33 0-7 1.17-7 3.5V19h14v-2.5c0-2.33-4.67-3.5-7-3.5zm8 0c-.29 0-.62.02-.97.05 1.16.84 1.97 1.97 1.97 3.45V19h6v-2.5c0-2.33-4.67-3.5-7-3.5z",
    "gavel": "M1 21h12v2H1zM5.2 8.1l2.8-2.8L22.2 19.5l-2.8 2.8L5.2 8.1zM11.7 1.4L14.5-1.4l5.7 5.6-2.9 2.9-5.6-5.7z",
    "safety": "M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z",
    "account": "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 3c1.66 0 3 1.34 3 3s-1.34 3-3 3-3-1.34-3-3 1.34-3 3-3zm0 14.2c-2.5 0-4.71-1.28-6-3.22.03-1.99 4-3.08 6-3.08 1.99 0 5.97 1.09 6 3.08-1.29 1.94-3.5 3.22-6 3.22z",
    "save": "M17 3H5c-1.11 0-2 .9-2 2v14c0 1.1.89 2 2 2h14c1.1 0 2-.9 2-2V7l-4-4zm-5 16c-1.66 0-3-1.34-3-3s1.34-3 3-3 3 1.34 3 3-1.34 3-3 3zm3-10H5V5h10v4z",
    "tune": "M3 17v2h6v-2H3zM3 5v2h10V5H3zm10 16v-2h8v-2h-8v-2h-2v6h2zM7 9v2H3v2h4v2h2V9H7zm14 4v-2H11v2h10zm-6-4h2V7h4V5h-4V3h-2v6z",
    "pause": "M6 19h4V5H6v14zm8-14v14h4V5h-4z",
    "play": "M8 5v14l11-7z",
    "sync": "M12 4V1L8 5l4 4V6c3.31 0 6 2.69 6 6 0 1.01-.25 1.97-.7 2.8l1.46 1.46C19.54 15.03 20 13.57 20 12c0-4.42-3.58-8-8-8zm0 14c-3.31 0-6-2.69-6-6 0-1.01.25-1.97.7-2.8L5.24 7.74C4.46 8.97 4 10.43 4 12c0 4.42 3.58 8 8 8v3l4-4-4-4v3z",
    "schedule": "M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67z",
    "done_all": "M18 7l-1.41-1.41-6.34 6.34 1.41 1.41L18 7zm4.24-1.41L11.66 16.17 7.48 12l-1.41 1.41L11.66 19l12-12-1.42-1.41zM.41 13.41L6 19l1.41-1.41L1.83 12 .41 13.41z",
    "rocket": "M12 2c0 0-4 2-4 8v3l-2 3v3l4-2h4l4 2v-3l-2-3v-3c0-6-4-8-4-8zm0 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2z",
    "cloud_upload": "M19.35 10.04C18.67 6.59 15.64 4 12 4 9.11 4 6.6 5.64 5.35 8.04 2.34 8.36 0 10.91 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96zM14 13v4h-4v-4H7l5-5 5 5h-3z",
    "delete": "M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z",
    "block": "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zM4 12c0-4.42 3.58-8 8-8 1.85 0 3.55.63 4.9 1.69L5.69 16.9C4.63 15.55 4 13.85 4 12zm8 8c-1.85 0-3.55-.63-4.9-1.69L18.31 7.1C19.37 8.45 20 10.15 20 12c0 4.42-3.58 8-8 8z",
    "arrow_forward": "M12 4l-1.41 1.41L16.17 11H4v2h12.17l-5.58 5.59L12 20l8-8z",
    "arrow_back": "M20 11H7.83l5.59-5.59L12 4l-8 8 8 8 1.41-1.41L7.83 13H20v-2z",
    "chevron_right": "M10 6L8.59 7.41 13.17 12l-4.58 4.59L10 18l6-6z",
    "chevron_down": "M7.41 8.59L12 13.17l4.59-4.58L18 10l-6 6-6-6 1.41-1.41z",
    "laptop": "M20 18c1.1 0 1.99-.9 1.99-2L22 6c0-1.1-.9-2-2-2H4c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2H0v2h24v-2h-4zM4 6h16v10H4V6z",
    "menu_book": "M21 5c-1.11-.35-2.33-.5-3.5-.5-1.95 0-4.05.4-5.5 1.5-1.45-1.1-3.55-1.5-5.5-1.5S2.45 4.9 1 6v14.65c0 .25.25.5.5.5.1 0 .15-.05.25-.05C3.1 20.45 5.05 20 6.5 20c1.95 0 4.05.4 5.5 1.5 1.35-.85 3.8-1.5 5.5-1.5 1.65 0 3.35.3 4.75 1.05.1.05.15.05.25.05.25 0 .5-.25.5-.5V6c-.6-.45-1.25-.75-2-1zm0 13.5c-1.1-.35-2.3-.5-3.5-.5-1.7 0-4.15.65-5.5 1.5V8c1.35-.85 3.8-1.5 5.5-1.5 1.2 0 2.4.15 3.5.5v11.5z",
    "fingerprint": "M17.81 4.47c-.08 0-.16-.02-.23-.06C15.66 3.42 14 3 12.01 3c-1.98 0-3.86.47-5.57 1.41-.24.13-.54.04-.68-.2-.13-.24-.04-.55.2-.68C7.82 2.52 9.86 2 12.01 2c2.13 0 3.99.47 6.03 1.52.25.13.34.43.21.67-.09.18-.26.28-.44.28z",
    "fact_check": "M20 3H4c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2zM9 17H5v-2h4v2zm0-4H5v-2h4v2zm0-4H5V7h4v2zm11 8h-7v-2h7v2zm0-4h-7v-2h7v2zm0-4h-7V7h7v2z",
    "receipt": "M19.5 3.5L18 2l-1.5 1.5L15 2l-1.5 1.5L12 2l-1.5 1.5L9 2 7.5 3.5 6 2 4.5 3.5 3 2v20l1.5-1.5L6 22l1.5-1.5L9 22l1.5-1.5L12 22l1.5-1.5L15 22l1.5-1.5L18 22l1.5-1.5L21 22V2l-1.5 1.5zM7 7h10v2H7V7zm10 10H7v-2h10v2zm0-4H7v-2h10v2z",
    "search_list": "M15.5 14h-.79l-.28-.27C15.41 12.59 16 11.11 16 9.5 16 5.91 13.09 3 9.5 3S3 5.91 3 9.5 5.91 16 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14zM7 9h5v1H7V9zm0 2h5v1H7v-1z",
    "more": "M6 10c-1.1 0-2 .9-2 2s.9 2 2 2 2-.9 2-2-.9-2-2-2zm12 0c-1.1 0-2 .9-2 2s.9 2 2 2 2-.9 2-2-.9-2-2-2zm-6 0c-1.1 0-2 .9-2 2s.9 2 2 2 2-.9 2-2-.9-2-2-2z",
}


def app_icon_path() -> str:
    return str(APP_DIR / "app_icon.png")


def _ensure_check_assets() -> None:
    assets = APP_DIR / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    white_check = assets / "check.svg"
    if not white_check.exists():
        white_check.write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
            '<path fill="#FFFFFF" d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg>',
            encoding="utf-8",
        )


def icon_svg_path(name: str, color: str, size: int) -> bytes:
    path = ICON_PATHS.get(name, ICON_PATHS["info"])
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" '
        f'viewBox="0 0 24 24"><path fill="{color}" d="{path}"/></svg>'
    )
    return svg.encode("utf-8")


_pixmap_cache: dict[tuple, QPixmap] = {}


def icon_pixmap(name: str, color: str = TEXT, size: int = 18, dpr: float = 2.0) -> QPixmap:
    key = (name, color, size, dpr)
    cached = _pixmap_cache.get(key)
    if cached is not None:
        return cached
    px = QPixmap(int(size * dpr), int(size * dpr))
    px.setDevicePixelRatio(dpr)
    px.fill(Qt.transparent)
    renderer = QSvgRenderer(QByteArray(icon_svg_path(name, color, 24)))
    painter = QPainter(px)
    painter.setRenderHint(QPainter.Antialiasing, True)
    # The pixmap has a device pixel ratio, so QPainter works in logical coordinates (0..size).
    renderer.render(painter, QRectF(0, 0, size, size))
    painter.end()
    _pixmap_cache[key] = px
    return px


def icon(name: str, color: str = TEXT, size: int = 18) -> QIcon:
    return QIcon(icon_pixmap(name, color, size))


def icon_label(name: str, color: str = TEXT, size: int = 18) -> QLabel:
    label = QLabel()
    label.setPixmap(icon_pixmap(name, color, size))
    label.setFixedSize(size, size)
    label.setStyleSheet("background: transparent;")
    return label


def check_asset_url() -> str:
    _ensure_check_assets()
    return (APP_DIR / "assets" / "check.svg").as_posix()


STYLESHEET = f"""
* {{ font-family: '{FONT}', 'Lato', 'Arial'; font-size: 13px; color: {TEXT}; }}
QMainWindow, QDialog {{ background: {BG}; }}
QToolTip {{ background: {NAVY}; color: white; border: 1px solid #2C425F; padding: 5px 8px; border-radius: 4px; }}
QScrollArea {{ border: 0; background: transparent; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QStackedWidget {{ background: transparent; }}

/* ---------------- auth ---------------- */
QWidget#authRoot {{ background: qradialgradient(cx:0.5, cy:0.32, radius:0.95, fx:0.5, fy:0.32,
    stop:0 #143A63, stop:0.45 #0B2340, stop:1 {NAVY}); }}
QLabel#authTitle {{ color: white; font-size: 23px; font-weight: 700; }}
QLabel#authBrand {{ color: white; font-size: 25px; font-weight: 700; }}
QLabel#authSub {{ color: #B9C7DA; font-size: 12px; }}
QLabel#authMuted {{ color: #9DB0C7; font-size: 13px; }}
QLabel#authFooter {{ color: #7F93AB; font-size: 11px; letter-spacing: 0.4px; }}
QLabel#authLabel {{ color: #E7EEF7; font-size: 12px; font-weight: 600; }}
QLabel#authError {{ color: #FF9C9C; font-size: 12px; }}
QLabel#authHint {{ color: #8EA5BF; font-size: 11px; }}
QFrame#authCard {{ background: #101C2E; border: 1px solid #2A3D58; border-radius: 16px; }}
QFrame#authDivider {{ background: #25364E; max-height: 1px; }}
QWidget#authRoot QLineEdit, QWidget#authRoot QComboBox {{
    background: #0A1728; border: 1px solid #344761; color: white; border-radius: 8px;
    padding: 10px 12px; font-size: 13px; selection-background-color: {BLUE};
}}
QWidget#authRoot QLineEdit:focus, QWidget#authRoot QComboBox:focus {{ border: 1px solid {BLUE_LIGHT}; }}
QWidget#authRoot QLineEdit[invalid="true"] {{ border: 1px solid #E06464; }}
QWidget#authRoot QLineEdit::placeholder {{ color: #7288A3; }}
QWidget#authRoot QCheckBox {{ color: #C3D0E0; }}
QWidget#authRoot QLabel#fieldError {{ color: #FF9C9C; }}
QPushButton#linkButton {{ background: transparent; border: 0; color: {BLUE}; padding: 4px 2px; font-weight: 600; }}
QPushButton#linkButton:hover {{ color: #005FA8; text-decoration: underline; }}
QWidget#authRoot QPushButton#linkButton {{ color: {SKY}; }}
QWidget#authRoot QPushButton#linkButton:hover {{ color: white; }}
QFrame#authNotice {{ background: #0D2A45; border: 1px solid #1E4A72; border-radius: 8px; }}

/* ---------------- shell ---------------- */
QFrame#sidebar {{ background: {NAVY}; border: 0; }}
QLabel#sideBrand {{ color: white; font-size: 19px; font-weight: 700; }}
QLabel#sideBrandSub {{ color: #8FA3BC; font-size: 11px; }}
QFrame#navButton {{ background: transparent; border-radius: 8px; }}
QFrame#navButton:hover {{ background: #12233A; }}
QFrame#navButton[active="true"] {{ background: {BLUE}; }}
QLabel#navLabel {{ background: transparent; color: #C6D2E1; font-size: 13px; font-weight: 500; }}
QFrame#navButton[active="true"] QLabel#navLabel {{ color: white; font-weight: 600; }}
QLabel#navBadge {{ background: {BLUE_LIGHT}; color: white; border-radius: 9px; font-size: 10px; font-weight: 700; padding: 1px 6px; }}
QFrame#navButton[active="true"] QLabel#navBadge {{ background: white; color: {BLUE}; }}
QLabel#navHeading {{ color: #6F859F; font-size: 10px; font-weight: 700; letter-spacing: 1px; padding: 8px 8px 4px 8px; }}
QFrame#topbar {{ background: white; border-bottom: 1px solid {BORDER}; }}
QLabel#topBrand {{ font-size: 15px; font-weight: 600; color: {TEXT}; }}
QLabel#topUserName {{ font-size: 12px; font-weight: 600; color: {TEXT}; }}
QLabel#topUserRole {{ font-size: 10px; color: {MUTED}; }}
QPushButton#iconButton {{ background: transparent; border: 0; border-radius: 15px; padding: 4px; }}
QPushButton#iconButton:hover {{ background: {BG}; }}
QLabel#bellBadge {{ background: #D92D20; color: white; border-radius: 8px; font-size: 9px; font-weight: 700; padding: 1px 4px; }}
QFrame#warningBar {{ background: #FFF8E7; border-bottom: 1px solid #F2D998; }}
QFrame#warningBar QLabel {{ color: #7A4C08; font-size: 12px; font-weight: 600; }}
QFrame#safeBanner {{ background: #FFF8E7; border: 1px solid #F0D08A; border-radius: 10px; }}
QFrame#safeBanner QLabel {{ color: #7A4C08; }}

/* ---------------- generic ---------------- */
QLabel#pageTitle {{ font-size: 23px; font-weight: 700; color: {TEXT}; }}
QLabel#pageSubtitle {{ font-size: 12px; color: {MUTED}; }}
QLabel#cardTitle {{ font-size: 15px; font-weight: 600; color: {TEXT}; }}
QLabel#cardSubtitle {{ font-size: 12px; color: {MUTED}; }}
QLabel#sectionTitle {{ font-size: 13px; font-weight: 700; color: {TEXT}; }}
QLabel#bannerHeading {{ background: transparent; color: #0B4F8A; font-size: 12px; font-weight: 700; }}
QLabel#rowTitle {{ color: {TEXT}; font-size: 12px; font-weight: 700; }}
QLabel#dialogTitle {{ color: {TEXT}; font-size: 16px; font-weight: 700; }}
QLabel#bodyText {{ color: #25364D; font-size: 12px; }}
QLabel#muted {{ color: {MUTED}; font-size: 12px; }}
QLabel#mutedSmall {{ color: {MUTED_LIGHT}; font-size: 11px; }}
QLabel#fieldLabel {{ font-size: 12px; font-weight: 600; color: #25364D; }}
QLabel#fieldError {{ font-size: 11px; color: #B42318; }}
QLabel#fieldHint {{ font-size: 11px; color: {MUTED_LIGHT}; }}
QLabel#metricLabel {{ font-size: 12px; font-weight: 600; color: {MUTED}; }}
QLabel#metricValue {{ font-size: 25px; font-weight: 700; color: {TEXT}; }}
QLabel#metricNote {{ font-size: 11px; color: {MUTED}; }}
QLabel#emptyTitle {{ font-size: 14px; font-weight: 600; color: {TEXT}; }}
QLabel#blueLink {{ color: {BLUE}; font-size: 12px; font-weight: 600; }}
QPushButton#linkButton {{ background: transparent; border: 0; color: {BLUE}; padding: 3px 2px; font-weight: 600; }}
QPushButton#linkButton:hover {{ color: {BLUE_HOVER}; }}
QPushButton#linkButton:disabled {{ color: {MUTED_LIGHT}; }}

QFrame#card {{ background: white; border: 1px solid {BORDER}; border-radius: 12px; }}
QFrame#subCard {{ background: #FAFCFF; border: 1px solid {BORDER_SOFT}; border-radius: 10px; }}
QFrame#listRow {{ background: white; border: 1px solid {BORDER}; border-radius: 10px; }}
QFrame#listRow[selected="true"] {{ background: #F2F8FF; border: 1px solid {BLUE_LIGHT}; }}
QFrame#listRow[clickable="true"]:hover {{ background: #F6FAFF; border: 1px solid #B9D6F6; }}
QFrame#statTile {{ background: white; border: 1px solid {BORDER}; border-radius: 12px; }}
QFrame#dropZone {{ background: #F8FBFF; border: 2px dashed #B9C9DE; border-radius: 12px; }}
QFrame#dropZone[dragging="true"] {{ background: #EAF4FF; border: 2px dashed {BLUE}; }}
QFrame#divider {{ background: {BORDER_SOFT}; max-height: 1px; min-height: 1px; border: 0; }}
QFrame#banner {{ border-radius: 10px; border: 1px solid #BDDDFF; background: #EAF4FF; }}
QFrame#banner[tone="success"] {{ background: #E9FBEF; border: 1px solid #A7E3BC; }}
QFrame#banner[tone="warning"] {{ background: #FFF8E7; border: 1px solid #F0D08A; }}
QFrame#banner[tone="danger"] {{ background: #FFF0EF; border: 1px solid #F4B9B5; }}
QFrame#banner[tone="neutral"] {{ background: #F4F7FC; border: 1px solid {BORDER}; }}
QLabel#bannerText {{ background: transparent; color: #0B4F8A; font-size: 12px; }}
QFrame#banner[tone="success"] QLabel#bannerText {{ color: #14532D; }}
QFrame#banner[tone="warning"] QLabel#bannerText {{ color: #78350F; }}
QFrame#banner[tone="danger"] QLabel#bannerText {{ color: #7A1C1C; }}
QFrame#banner[tone="neutral"] QLabel#bannerText {{ color: {TEXT}; }}

/* pills */
QFrame#pill {{ border-radius: 10px; border: 1px solid transparent; }}
QLabel#pillText {{ font-size: 11px; font-weight: 600; background: transparent; }}
QFrame#pill[tone="success"] {{ background: {GREEN_BG}; border-color: #A7E3BC; }}
QFrame#pill[tone="success"] QLabel#pillText {{ color: #14532D; }}
QFrame#pill[tone="warning"] {{ background: {AMBER_BG}; border-color: #F0D08A; }}
QFrame#pill[tone="warning"] QLabel#pillText {{ color: #78350F; }}
QFrame#pill[tone="danger"] {{ background: {RED_BG}; border-color: #F4B9B5; }}
QFrame#pill[tone="danger"] QLabel#pillText {{ color: #7A1C1C; }}
QFrame#pill[tone="info"] {{ background: {BLUE_SOFT}; border-color: #BBDCFF; }}
QFrame#pill[tone="info"] QLabel#pillText {{ color: #005FAA; }}
QFrame#pill[tone="neutral"] {{ background: #EEF2F8; border-color: #DCE4F0; }}
QFrame#pill[tone="neutral"] QLabel#pillText {{ color: #4A596C; }}
QFrame#pill[tone="purple"] {{ background: {PURPLE_BG}; border-color: #D8CCFA; }}
QFrame#pill[tone="purple"] QLabel#pillText {{ color: #55309E; }}

/* buttons */
QPushButton {{ background: white; color: #1B2B40; border: 1px solid #C9D5E6; border-radius: 8px;
    padding: 8px 14px; font-weight: 600; font-size: 12px; }}
QPushButton:hover {{ background: #F1F7FF; border-color: #A9C7EA; }}
QPushButton:pressed {{ background: #E4F0FD; }}
QPushButton:disabled {{ background: #EDF1F6; color: #9AA5B5; border-color: #DCE4EE; }}
QPushButton:focus {{ border: 1px solid {BLUE_LIGHT}; }}
QPushButton#primary {{ background: {BLUE}; color: white; border: 1px solid {BLUE}; }}
QPushButton#primary:hover {{ background: {BLUE_HOVER}; border-color: {BLUE_HOVER}; }}
QPushButton#primary:pressed {{ background: #005BA8; }}
QPushButton#primary:disabled {{ background: #9CC9EF; border-color: #9CC9EF; color: #F2F8FF; }}
QPushButton#primary:focus {{ border: 1px solid #005BA8; }}
QPushButton#secondary {{ background: white; color: #1B2B40; border: 1px solid #C9D5E6; }}
QPushButton#secondary:hover {{ background: #F1F7FF; border-color: #A9C7EA; }}
QPushButton#dangerButton {{ background: white; color: #A83639; border: 1px solid #E9B7B4; }}
QPushButton#dangerButton:hover {{ background: #FFF0EF; border-color: #D98C88; }}
QPushButton#softPrimary {{ background: #E8F3FF; color: #005FAA; border: 1px solid #BBDCFF; }}
QPushButton#softPrimary:hover {{ background: #D7EAFF; }}
QPushButton#iconButton:disabled {{ background: transparent; }}
QWidget#authRoot QPushButton#primary {{ padding: 11px 18px; font-size: 13px; }}

QPushButton#filterTab {{ background: transparent; border: 0; color: {MUTED}; padding: 7px 10px; font-size: 12px; font-weight: 600; border-radius: 6px; }}
QPushButton#filterTab:hover {{ background: #F0F5FC; color: {TEXT}; }}
QPushButton#filterTab[active="true"] {{ background: {BLUE}; color: white; }}
QPushButton#filterTab, QPushButton#primary, QPushButton#secondary {{ border-radius: 8px; }}

/* inputs */
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QSpinBox {{ background: white; border: 1px solid #CBD6E4;
    border-radius: 8px; padding: 8px 11px; color: {TEXT}; selection-background-color: {BLUE}; selection-color: white; }}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus {{ border: 1px solid {BLUE}; }}
QLineEdit:disabled, QComboBox:disabled {{ background: #F2F5FA; color: #8391A3; }}
QLineEdit[invalid="true"] {{ border: 1px solid #D46B6B; background: #FFFBFB; }}
QLineEdit::placeholder {{ color: #98A4B4; }}
QComboBox::drop-down {{ border: 0; width: 24px; }}
QComboBox QAbstractItemView {{ background: white; border: 1px solid {BORDER}; selection-background-color: {BLUE}; selection-color: white; outline: 0; padding: 4px; }}
QCheckBox {{ spacing: 8px; color: {TEXT}; font-size: 12px; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid #A9B8CC; border-radius: 4px; background: white; }}
QCheckBox::indicator:hover {{ border-color: {BLUE}; }}
QCheckBox::indicator:checked {{ background: {BLUE}; border-color: {BLUE}; image: url("{check_asset_url()}"); }}
QCheckBox::indicator:disabled {{ background: #E8EDF4; border-color: #D2DCE9; }}
QCheckBox:focus {{ color: {BLUE}; }}

QProgressBar {{ background: #E4EDF8; border: 0; border-radius: 4px; max-height: 7px; min-height: 7px; text-align: center; color: transparent; }}
QProgressBar::chunk {{ background: {BLUE}; border-radius: 4px; }}

/* tables */
QTableWidget {{ background: white; alternate-background-color: #FAFCFF; border: 0; gridline-color: #EDF2F8;
    selection-background-color: #E9F4FF; selection-color: {TEXT}; outline: 0; }}
QTableWidget:focus {{ border: 1px solid {BLUE_LIGHT}; }}
QTableWidget::item {{ padding: 9px 8px; border-bottom: 1px solid #EFF3F9; }}
QHeaderView::section {{ background: #F7FAFE; color: #5E6C7E; border: 0; border-bottom: 1px solid {BORDER};
    padding: 9px 8px; font-size: 11px; font-weight: 700; }}
QTableCornerButton::section {{ background: #F7FAFE; border: 0; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: #C8D4E3; border-radius: 4px; min-height: 28px; }}
QScrollBar::handle:vertical:hover {{ background: #AFBED2; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: transparent; }}
QScrollBar:horizontal {{ background: transparent; height: 9px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: #C8D4E3; border-radius: 4px; min-width: 28px; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}

QMenu {{ background: white; border: 1px solid {BORDER}; border-radius: 8px; padding: 4px; }}
QMenu::item {{ padding: 7px 18px; border-radius: 5px; }}
QMenu::item:selected {{ background: {BLUE_SOFT}; color: {BLUE}; }}
QListWidget {{ background: white; border: 1px solid {BORDER}; border-radius: 10px; outline: 0; padding: 4px; }}
QListWidget:focus {{ border: 1px solid {BLUE_LIGHT}; }}
QListWidget::item {{ padding: 9px 10px; border-radius: 7px; }}
QListWidget::item:selected {{ background: {BLUE_SOFT}; color: {BLUE}; }}

QFrame#bubbleIn {{ background: #F0F4FA; border: 1px solid #E2E9F3; border-radius: 12px; }}
QFrame#bubbleOut {{ background: {BLUE}; border: 1px solid {BLUE}; border-radius: 12px; }}
QLabel#bubbleTextIn {{ background: transparent; color: {TEXT}; font-size: 13px; }}
QLabel#bubbleTextOut {{ background: transparent; color: white; font-size: 13px; }}
QLabel#bubbleMetaIn {{ background: transparent; color: {MUTED}; font-size: 10px; }}
QLabel#bubbleMetaOut {{ background: transparent; color: #D6EBFF; font-size: 10px; }}
QLabel#avatar {{ font-weight: 700; font-size: 13px; border-radius: 18px; background: {BLUE_SOFT}; color: #005FAA; }}
QLabel#avatarNavy {{ font-weight: 700; font-size: 14px; border-radius: 20px; background: {NAVY}; color: white; }}
QFrame#detailPanel {{ background: #F7FAFE; border: 1px solid {BORDER}; border-radius: 10px; }}
QLabel#kpiBig {{ font-size: 21px; font-weight: 700; color: {TEXT}; }}
QLabel#inspectionClean {{ color: {GREEN}; font-weight: 600; font-size: 12px; }}
QLabel#inspectionWarn {{ color: {AMBER}; font-weight: 600; font-size: 12px; }}
QLabel#inspectionBad {{ color: {RED}; font-weight: 600; font-size: 12px; }}
"""


def apply_theme(app: QApplication) -> None:
    app.setStyle("Fusion")
    font = QFont(FONT, 10)
    font.setHintingPreference(QFont.PreferNoHinting)
    app.setFont(font)
    _ensure_check_assets()
    app.setStyleSheet(STYLESHEET)
    # Runtime window icon rendered from the Bluetooth glyph.
    try:
        from PySide6.QtGui import QIcon
        px = icon_pixmap("bluetooth", "#FFFFFF", 64, 1.0)
        from PySide6.QtGui import QPixmap
        canvas = QPixmap(64, 64)
        canvas.fill(QColor(NAVY))
        p = QPainter(canvas)
        p.drawPixmap(12, 12, px)
        p.end()
        canvas.save(app_icon_path(), "PNG")
        app.setWindowIcon(QIcon(canvas))
    except Exception:
        pass
