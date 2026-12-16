"""Einstellungsfenster (Strg+, oder Zahnrad in der Leiste)."""
import json
from pathlib import Path

from PyQt6.QtCore import QUrl
from PyQt6.QtGui import QAction, QKeySequence
from PyQt6.QtWebEngineCore import QWebEngineSettings
from PyQt6.QtWidgets import (QCheckBox, QDialog, QDialogButtonBox, QLabel, QLineEdit,
                             QMessageBox, QPlainTextEdit, QPushButton, QToolBar, QVBoxLayout)

import security
from lang import T

FILE = Path(__file__).resolve().parent / "browser_settings.json"
OPTIONS = [("block_trackers", True, "Block trackers"), ("block_webgl", False, "Block WebGL/Canvas"),
           ("http_warn", True, "Warn before HTTP"), ("scan_downloads", True, "Virus scan for downloads"),
           ("ask_permissions", True, "Ask for permissions (otherwise deny)")]


def show(browser):
    cfg = browser.settings
    dialog = QDialog(browser)
    dialog.setWindowTitle(T("Settings"))
    layout = QVBoxLayout(dialog)
    boxes = {}
    for key, default, label in OPTIONS:
        boxes[key] = QCheckBox(T(label))
        boxes[key].setChecked(cfg.get(key, default))
        layout.addWidget(boxes[key])
    layout.addWidget(QLabel(T("Proxy (restart required)")))
    proxy = QLineEdit(cfg.get("proxy", ""))
    proxy.setPlaceholderText("socks5://127.0.0.1:9050")
    layout.addWidget(proxy)
    layout.addWidget(QLabel(T("Exceptions (one domain per line)")))
    allow = QPlainTextEdit("\n".join(cfg.get("allowlist", [])))
    layout.addWidget(allow)
    clear = QPushButton(T("Clear log"))
    clear.clicked.connect(security.clear_log)
    layout.addWidget(clear)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save
                               | QDialogButtonBox.StandardButton.Cancel)
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    if not dialog.exec():
        return
    text = proxy.text().strip()
    if text and not security.valid_proxy(QUrl(text)):
        QMessageBox.warning(browser, T("Settings"), "Proxy: http://host:port / socks5://host:port")
        text = cfg.get("proxy", "")
    cfg.update({key: box.isChecked() for key, box in boxes.items()})
    cfg["proxy"] = text
    cfg["allowlist"] = [d.strip().lower() for d in allow.toPlainText().splitlines() if d.strip()]
    try:
        FILE.write_text(json.dumps(cfg), encoding="utf-8")
    except OSError as e:
        QMessageBox.warning(browser, T("Settings"), str(e))
    apply(browser.profile, cfg)


def apply(profile, cfg):
    profile.interceptor.block_trackers = cfg.get("block_trackers", True)
    profile.interceptor.allow = set(cfg.get("allowlist", []))
    for name in ("WebGLEnabled", "ReadingFromCanvasEnabled"):
        attr = getattr(QWebEngineSettings.WebAttribute, name, None)
        if attr is not None:
            profile.settings().setAttribute(attr, not cfg.get("block_webgl", False))


def install(browser):
    action = QAction("⚙", browser)
    action.setToolTip(T("Settings"))
    action.setShortcut(QKeySequence("Ctrl+,"))
    action.triggered.connect(lambda _=False: show(browser))
    browser.findChild(QToolBar).addAction(action)
