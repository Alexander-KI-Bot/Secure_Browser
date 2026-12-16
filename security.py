"""Sicherheitsfunktionen für secure_browser.py (im selben Ordner ablegen)."""
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QProcess, QStandardPaths, QUrl
from PyQt6.QtNetwork import QNetworkProxy
from PyQt6.QtWebEngineCore import (QWebEngineSettings,
                                   QWebEngineUrlRequestInfo, QWebEngineUrlRequestInterceptor)
from PyQt6.QtWidgets import QFileDialog, QMessageBox

from lang import T

LOG_FILE = Path(__file__).resolve().parent / "security.log"
CONFIG = {}   # gleiche Einstellungen wie im Browser
TRACKERS = {
    "doubleclick.net", "google-analytics.com", "googletagmanager.com", "googlesyndication.com",
    "googleadservices.com", "adservice.google.com", "connect.facebook.net", "scorecardresearch.com",
    "hotjar.com", "criteo.com", "criteo.net", "taboola.com", "outbrain.com", "adnxs.com",
    "quantserve.com", "rubiconproject.com", "pubmatic.com", "openx.net", "casalemedia.com",
    "adsrvr.org", "bidswitch.net", "smartadserver.com", "moatads.com", "adform.net",
    "demdex.net", "omtrdc.net", "bluekai.com", "krxd.net", "exelator.com", "agkn.com",
    "rlcdn.com", "3lift.com", "sharethrough.com", "teads.tv", "yieldmo.com", "media.net",
    "chartbeat.com", "newrelic.com", "nr-data.net", "fullstory.com", "mouseflow.com",
    "crazyegg.com", "amplitude.com", "heapanalytics.com", "appsflyer.com", "adjust.com",
    "analytics.tiktok.com", "ads-twitter.com", "ads.linkedin.com", "bat.bing.com",
    "mc.yandex.ru", "amazon-adsystem.com", "mixpanel.com", "segment.io", "clarity.ms",
}
DANGEROUS = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".sh", ".app", ".scr", ".com", ".vbs",
             ".js", ".jar", ".dmg", ".pkg", ".deb", ".rpm", ".apk", ".lnk", ".reg", ".appimage"}
_listeners = []
_scans = set()


def load_trackers(path: Path) -> set:
    """Optionale Liste trackers.txt: eine Domain pro Zeile, auch im hosts-Format."""
    if not path.is_file():
        return set()
    lines = (l.split("#")[0].split() for l in path.read_text("utf-8", "ignore").splitlines())
    return {p[-1].lower() for p in lines if p and "." in p[-1] and p[-1] != "0.0.0.0"}


def matches_set(host: str, domains: set) -> bool:
    parts = host.split(".")
    return any(".".join(parts[i:]) in domains for i in range(len(parts)))


def valid_proxy(url: QUrl) -> bool:
    return (url.scheme() in ("http", "socks5") and bool(url.host())
            and url.port() > 0 and not url.userInfo())


TRACKERS |= load_trackers(Path(__file__).resolve().parent / "trackers.txt")


def on_event(callback):
    _listeners.append(callback)


def log(event: str, url: QUrl | None = None):
    """Nur Schema und Host speichern: keine Pfade, Parameter, Cookies oder Passwörter."""
    where = f" {url.scheme()}://{url.host()}" if url else ""
    try:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {event}{where}\n")
    except OSError as e:
        print("Protokollfehler:", e)
    for callback in _listeners:
        callback(event + where)


def clear_log():
    LOG_FILE.unlink(missing_ok=True)


def matches(host: str, domains) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def site(host: str) -> str:
    return ".".join(host.split(".")[-2:])   # Näherung für "gleiche Website"


class Interceptor(QWebEngineUrlRequestInterceptor):
    def __init__(self, settings: dict, parent=None):
        super().__init__(parent)
        self.block_trackers = settings.get("block_trackers", True)
        self.allow = set(settings.get("allowlist", []))

    def interceptRequest(self, info):
        url, first = info.requestUrl(), info.firstPartyUrl()
        main = info.resourceType() == QWebEngineUrlRequestInfo.ResourceType.ResourceTypeMainFrame
        reason = None
        if url.scheme() in ("file", "ftp"):
            reason = "Protokoll blockiert"
        elif not main and first.scheme() == "https" and url.scheme() in ("http", "ws"):
            reason = "Mixed Content blockiert"
        elif (not main and self.block_trackers and matches_set(url.host(), TRACKERS)
              and site(url.host()) != site(first.host())
              and not matches(first.host(), self.allow)):
            reason = "Tracker blockiert"
        if reason:
            info.block(True)
            log(reason, url)


def check_navigation(page, url: QUrl, main: bool) -> bool:
    """True = Navigation erlaubt. Gilt für Hauptseite, Unterframes und Weiterleitungen."""
    scheme = url.scheme()
    if main and page.internal and scheme in ("data", "about"):
        page.internal = False           # eigene Start-/Fehlerseite
        return True
    if url.toString() in ("about:blank", "about:srcdoc") or (not main and scheme == "blob"):
        return True
    if scheme not in ("http", "https") or not url.isValid() or not url.host():
        log("Navigation blockiert", url)
        return False
    if url.userInfo():
        log("URL mit Zugangsdaten blockiert", url)
        return False
    if main and scheme == "http" and CONFIG.get("http_warn", True) and url.host() not in page.browser.http_allowed:
        answer = QMessageBox.question(
            page.browser, T("Insecure connection"),
            f"{url.host()}\n{T('This page is not encrypted (HTTP). Open anyway?')}",
            defaultButton=QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            log("HTTP abgelehnt", url)
            return False
        page.browser.http_allowed.add(url.host())
    return True


def harden(profile, settings: dict):
    global CONFIG
    CONFIG = settings
    A = QWebEngineSettings.WebAttribute
    s = profile.settings()
    values = {
        "JavascriptCanOpenWindows": False, "JavascriptCanPaste": False,
        "AllowWindowActivationFromJavaScript": False, "DnsPrefetchEnabled": False,
        "NavigateOnDropEnabled": False, "WebRTCPublicInterfacesOnly": True,
    }
    if settings.get("block_webgl", False):      # Fingerprinting-Schutz, kann Seiten stören
        values.update(WebGLEnabled=False, ReadingFromCanvasEnabled=False)
    for name, value in values.items():
        if hasattr(A, name):                    # ältere Qt-Versionen
            s.setAttribute(getattr(A, name), value)
    s.setUnknownUrlSchemePolicy(
        QWebEngineSettings.UnknownUrlSchemePolicy.DisallowUnknownUrlSchemes)
    profile.interceptor = Interceptor(settings, profile)
    profile.setUrlRequestInterceptor(profile.interceptor)


def apply_proxy(settings: dict):
    """settings["proxy"] z. B. "socks5://127.0.0.1:9050". Ohne Zugangsdaten."""
    text = settings.get("proxy")
    if not text:
        return
    url = QUrl(text)
    types = {"http": QNetworkProxy.ProxyType.HttpProxy,
             "socks5": QNetworkProxy.ProxyType.Socks5Proxy}
    if not valid_proxy(url):
        sys.exit("Ungültiger Proxy, Start abgebrochen (keine Direktverbindung).")
    QNetworkProxy.setApplicationProxy(
        QNetworkProxy(types[url.scheme()], url.host(), url.port()))


def keep_sandbox():
    os.environ.pop("QTWEBENGINE_DISABLE_SANDBOX", None)
    flags = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "").split()
    bad = ("--no-sandbox", "--disable-web-security", "--ignore-certificate-errors",
           "--single-process", "--allow-running-insecure-content")
    flags = [f for f in flags if not f.startswith(bad)]
    flags.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
    os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = " ".join(flags)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        sys.exit("Bitte nicht als root starten.")


def ask_permission(browser, permission):
    origin = permission.origin()
    name = permission.permissionType().name
    answer = QMessageBox.StandardButton.No
    if CONFIG.get("ask_permissions", True):
        answer = QMessageBox.question(
            browser, T("Permission"),
            f"{origin.host()}: {name}\n{T('Allow this website access?')}",
            defaultButton=QMessageBox.StandardButton.No)
    if answer == QMessageBox.StandardButton.Yes and origin.scheme() == "https":
        permission.grant()
    else:
        permission.deny()
        log(f"Berechtigung verweigert ({name})", origin)


def scan(path: Path):
    """Virenscan mit Defender bzw. ClamAV, falls vorhanden."""
    if not CONFIG.get("scan_downloads", True):
        return
    if sys.platform == "win32":
        exe = Path(os.environ.get("ProgramFiles", r"C:\Program Files"),
                   "Windows Defender", "MpCmdRun.exe")
        program = str(exe) if exe.is_file() else None
        args, infected = ["-Scan", "-ScanType", "3", "-File", str(path),
                          "-DisableRemediation"], 2
    else:
        program = shutil.which("clamscan")
        args, infected = ["--no-summary", str(path)], 1
    if not program:
        log("Kein Virenscanner gefunden, Datei ungeprüft")
        return
    process = QProcess()
    _scans.add(process)

    def done(code, _status):
        _scans.discard(process)
        if code == infected:
            log("Malware-Fund")
            QMessageBox.critical(
                None, "Malware", f"{T('Threat found, do not open the file:')}\n{path}")
        else:
            log("Scan ohne Fund" if code == 0 else f"Scan fehlgeschlagen (Code {code})")

    process.finished.connect(done)
    process.start(program, args)


def handle_download(download):
    url = download.url()
    name = Path(download.downloadFileName().replace("\\", "/")).name
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"|?*\u202e') or "download"
    if url.scheme() not in ("https", "http", "blob", "data"):
        log("Download blockiert", url)
        download.cancel()
        return
    suffixes = [s.lower() for s in Path(name).suffixes]
    if suffixes and suffixes[-1] in DANGEROUS:
        double = "\n" + T("WARNING: double extension!")
        answer = QMessageBox.warning(
            None, T("Executable file"),
            T("This file can run code:")
            + f"\n{name}\n{url.host()}" + (double if len(suffixes) > 1 else ""),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            log("Download abgelehnt", url)
            download.cancel()
            return
    folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
    target, _ = QFileDialog.getSaveFileName(None, T("Save download"),
                                            str(Path(folder) / name))
    if not target:                      # Überschreiben bestätigt der Dialog selbst
        download.cancel()
        return
    path = Path(target)
    download.setDownloadDirectory(str(path.parent))
    download.setDownloadFileName(path.name)

    def finished():
        if not download.isFinished():
            return
        if download.state() == download.DownloadState.DownloadCompleted:
            scan(path)
        else:
            log("Download fehlgeschlagen", url)

    download.isFinishedChanged.connect(finished)
    download.accept()


def wipe(profile):
    profile.cookieStore().deleteAllCookies()
    profile.clearHttpCache()
    profile.clearAllVisitedLinks()
