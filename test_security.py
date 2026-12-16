"""Start: pytest test_security.py  (ohne Internet)"""
import os
from types import SimpleNamespace as NS
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
from PyQt6.QtCore import QUrl
from PyQt6.QtWebEngineCore import QWebEngineUrlRequestInfo as Info
from PyQt6.QtWidgets import QApplication, QMessageBox

import lang
import security

app = QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "LOG_FILE", tmp_path / "test.log")
    monkeypatch.setattr(security, "CONFIG", {})
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.No)
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: QMessageBox.StandardButton.No)


def page():
    return NS(internal=False, browser=NS(http_allowed=set()))


@pytest.mark.parametrize("url", ["file:///etc/passwd", "javascript:alert(1)", "data:text/html,x",
                                 "ftp://a.de/x", "foo://bar", "https://user:pw@a.de"])
@pytest.mark.parametrize("main", [True, False])
def test_blocked(url, main):
    assert not security.check_navigation(page(), QUrl(url), main)


def test_https_and_internal_page():
    assert security.check_navigation(page(), QUrl("https://example.com"), True)
    p = page()
    p.internal = True
    assert security.check_navigation(p, QUrl("data:text/html,x"), True)
    assert not security.check_navigation(p, QUrl("data:text/html,x"), True)


def test_http_needs_confirmation(monkeypatch):
    assert not security.check_navigation(page(), QUrl("http://a.de"), True)
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    assert security.check_navigation(page(), QUrl("http://a.de"), True)


@pytest.mark.parametrize("url,first,blocked", [
    ("https://x.doubleclick.net/a", "https://news.de", True),
    ("http://cdn.de/a.js", "https://news.de", True),
    ("https://cdn.de/a.js", "https://news.de", False),
    ("https://notdoubleclick.net/a", "https://news.de", False)])
def test_interceptor(url, first, blocked):
    info = MagicMock()
    info.requestUrl.return_value = QUrl(url)
    info.firstPartyUrl.return_value = QUrl(first)
    info.resourceType.return_value = Info.ResourceType.ResourceTypeScript
    security.Interceptor({}).interceptRequest(info)
    assert info.block.called == blocked


@pytest.mark.parametrize("url,name", [("ftp://a.de/f", "f.txt"),
                                      ("https://a.de/f", "rechnung.pdf.exe")])
def test_download_rejected(url, name):
    download = MagicMock()
    download.url.return_value = QUrl(url)
    download.downloadFileName.return_value = name
    security.handle_download(download)
    download.cancel.assert_called_once()
    download.accept.assert_not_called()


@pytest.mark.parametrize("proxy", ["ftp://a:1", "socks5://u:p@a:1", "socks5://a"])
def test_bad_proxy_stops(proxy):
    with pytest.raises(SystemExit):
        security.apply_proxy({"proxy": proxy})


def test_tracker_file_and_log(tmp_path):
    f = tmp_path / "trackers.txt"
    f.write_text("# x\n0.0.0.0 bad.example\nads.test\n")
    assert security.load_trackers(f) == {"bad.example", "ads.test"}
    security.log("x", QUrl("https://a.de/geheim?token=1"))
    assert "geheim" not in security.LOG_FILE.read_text()


def test_translations_complete():
    assert all(len(row.split("|")) == len(lang.KEYS) for row in lang.TABLE.values())
