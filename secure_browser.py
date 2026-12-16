"""
Sicherer Mini-Browser (PyQt6 + Chromium/QtWebEngine)
    Sicherheitsfunktionen:

        Privates Profil: Cookies, Cache und Verlauf werden nicht auf der Festplatte gespeichert.
        HTTPS als Standard: Bei unverschlüsselten http-Seiten kommt eine Warnung.
        Zertifikate: Ungültige oder gefälschte Zertifikate werden blockiert.
        Berechtigungen: Kamera, Mikrofon und Standort sind standardmäßig verweigert.
        Plugins und Zugriffe: Plugins, Bildschirmaufnahme und Zugriff auf lokale Dateien sind deaktiviert.
        Downloads: Jeder Download braucht deine Bestätigung.
        Navigation: Nur http und https sind erlaubt.

Installation:  
    pip install -U PyQt6 PyQt6-WebEngine
    pip install pytest

Start:         python secure_browser.py
Falls website flackert wegen GPU:  python secure_browser.py --software

Ordner-Inhalt (alles im selben Ordner, läuft unter Windows/Linux/macOS):
    secure_browser.py
    secure_browser.jpeg   <- Fenster-Icon + Hintergrund der Startseite
    security.py
    browser_settings.json
"""

import base64
import json
import os
import sys
from functools import lru_cache
from pathlib import Path
from string import Template
from urllib.parse import quote_plus

import security
import settings_ui

from PyQt6.QtCore import (QBuffer, QByteArray, QIODevice, QLibraryInfo, QLocale, QSize, Qt,
                          QTranslator, QUrl)
from PyQt6.QtGui import (QAction, QColor, QIcon, QImage, QKeySequence, QPainter, QPalette,
                         QPen, QPixmap)
from PyQt6.QtSvg import QSvgRenderer
from PyQt6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile, QWebEngineSettings
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import (
    QApplication, QFileDialog, QLineEdit, QMainWindow, QMessageBox,
    QHBoxLayout, QPushButton, QTabBar, QTabWidget, QToolBar, QToolButton, QWidget,
)

BASE_DIR = Path(__file__).resolve().parent
SETTINGS_FILE = BASE_DIR / "browser_settings.json"
SEARCH = "https://www.google.com/search?q="

# ----------------------------------------------------------------- Sprache (folgt dem System)
def detect_languages() -> list:
    """Anzeigesprachen des Systems, z. B. ["de-DE", "en-US"] (wichtigste zuerst)."""
    for arg in list(sys.argv):                       # Test: python secure_browser.py --ui-lang=en
        if arg.startswith("--ui-lang="):
            sys.argv.remove(arg)
            return [arg.split("=", 1)[1]]
    langs = []
    for l in QLocale.system().uiLanguages():
        # Schrift-Teil entfernen: "de-Latn-DE" -> "de-DE" (Websites kennen nur die kurze Form)
        parts = [p for p in l.replace("_", "-").split("-") if not (len(p) == 4 and p.isalpha())]
        tag = "-".join(parts)
        if tag and tag not in langs:
            langs.append(tag)
    return langs or [QLocale.system().bcp47Name() or "en"]


LANGS = detect_languages()
LANG = LANGS[0].split("-")[0].lower()


def accept_language() -> str:
    """Accept-Language-Header für Websites (YouTube, Google usw.)."""
    items = []
    for l in LANGS + [LANG]:
        if l not in items:
            items.append(l)
    if not any(i.lower().startswith("en") for i in items):
        items.append("en")
    return ",".join(i if n == 0 else f"{i};q={max(1 - 0.1 * n, 0.1):.1f}" for n, i in enumerate(items))


TEXTS = {
    "en": dict(back="Back", forward="Forward", reload="Reload", stop="Stop", home="Home page",
               new_tab="New tab (Ctrl+T)", close_tab="Close tab", go="Go", tab="Tab",
               url_ph="Enter address or search term …",
               start_ph="Search with Google or enter an address …",
               light="Light mode", dark="Dark mode", dl_title="Save download",
               cert_title="Security warning", cert_text="Invalid certificate – page blocked:",
               insecure_title="Insecure connection",
               insecure_text="This page does not use HTTPS (unencrypted). Open anyway?",
               err_title="Page could not be loaded",
               err_text="Check your internet connection, proxy/firewall, system clock and the address."),
    "de": dict(back="Zurück", forward="Vor", reload="Neu laden", stop="Stopp", home="Startseite",
               new_tab="Neuer Tab (Strg+T)", close_tab="Tab schließen", go="Los", tab="Tab",
               url_ph="Adresse oder Suchbegriff eingeben …",
               start_ph="Mit Google suchen oder Adresse eingeben …",
               light="Heller Modus", dark="Dunkler Modus", dl_title="Download speichern",
               cert_title="Sicherheitswarnung", cert_text="Ungültiges Zertifikat – Seite blockiert:",
               insecure_title="Unsichere Verbindung",
               insecure_text="Diese Seite nutzt kein HTTPS (unverschlüsselt). Trotzdem öffnen?",
               err_title="Seite konnte nicht geladen werden",
               err_text="Prüfe Internetverbindung, Proxy/Firewall, Systemuhrzeit und die Adresse."),
    "fr": dict(back="Retour", forward="Suivant", reload="Actualiser", stop="Arrêter",
               home="Page d'accueil", new_tab="Nouvel onglet (Ctrl+T)", close_tab="Fermer l'onglet",
               go="Aller", tab="Onglet", url_ph="Saisissez une adresse ou une recherche …",
               start_ph="Rechercher avec Google ou saisir une adresse …",
               light="Mode clair", dark="Mode sombre", dl_title="Enregistrer le téléchargement",
               cert_title="Avertissement de sécurité",
               cert_text="Certificat invalide – page bloquée :",
               insecure_title="Connexion non sécurisée",
               insecure_text="Cette page n'utilise pas HTTPS (non chiffrée). Ouvrir quand même ?",
               err_title="Impossible de charger la page",
               err_text="Vérifiez votre connexion Internet, le proxy/pare-feu, l'heure du système et l'adresse."),
    "es": dict(back="Atrás", forward="Adelante", reload="Recargar", stop="Detener",
               home="Página de inicio", new_tab="Nueva pestaña (Ctrl+T)", close_tab="Cerrar pestaña",
               go="Ir", tab="Pestaña", url_ph="Introduce una dirección o un término de búsqueda …",
               start_ph="Busca con Google o introduce una dirección …",
               light="Modo claro", dark="Modo oscuro", dl_title="Guardar descarga",
               cert_title="Advertencia de seguridad",
               cert_text="Certificado no válido – página bloqueada:",
               insecure_title="Conexión no segura",
               insecure_text="Esta página no usa HTTPS (sin cifrar). ¿Abrir de todos modos?",
               err_title="No se pudo cargar la página",
               err_text="Comprueba tu conexión a Internet, el proxy/cortafuegos, la hora del sistema y la dirección."),
    "it": dict(back="Indietro", forward="Avanti", reload="Ricarica", stop="Interrompi",
               home="Pagina iniziale", new_tab="Nuova scheda (Ctrl+T)", close_tab="Chiudi scheda",
               go="Vai", tab="Scheda", url_ph="Inserisci un indirizzo o un termine di ricerca …",
               start_ph="Cerca con Google o inserisci un indirizzo …",
               light="Modalità chiara", dark="Modalità scura", dl_title="Salva download",
               cert_title="Avviso di sicurezza",
               cert_text="Certificato non valido – pagina bloccata:",
               insecure_title="Connessione non sicura",
               insecure_text="Questa pagina non usa HTTPS (non crittografata). Aprire comunque?",
               err_title="Impossibile caricare la pagina",
               err_text="Controlla la connessione a Internet, proxy/firewall, l'ora di sistema e l'indirizzo."),
    "tr": dict(back="Geri", forward="İleri", reload="Yenile", stop="Durdur", home="Ana sayfa",
               new_tab="Yeni sekme (Ctrl+T)", close_tab="Sekmeyi kapat", go="Git", tab="Sekme",
               url_ph="Adres veya arama terimi girin …",
               start_ph="Google ile ara veya adres gir …",
               light="Açık mod", dark="Koyu mod", dl_title="İndirmeyi kaydet",
               cert_title="Güvenlik uyarısı", cert_text="Geçersiz sertifika – sayfa engellendi:",
               insecure_title="Güvenli olmayan bağlantı",
               insecure_text="Bu sayfa HTTPS kullanmıyor (şifresiz). Yine de açılsın mı?",
               err_title="Sayfa yüklenemedi",
               err_text="İnternet bağlantınızı, proxy/güvenlik duvarını, sistem saatini ve adresi kontrol edin."),
    "pt": dict(back="Voltar", forward="Avançar", reload="Recarregar", stop="Parar",
               home="Página inicial", new_tab="Nova guia (Ctrl+T)", close_tab="Fechar guia",
               go="Ir", tab="Guia", url_ph="Digite um endereço ou termo de pesquisa …",
               start_ph="Pesquise no Google ou digite um endereço …",
               light="Modo claro", dark="Modo escuro", dl_title="Salvar download",
               cert_title="Aviso de segurança", cert_text="Certificado inválido – página bloqueada:",
               insecure_title="Conexão não segura",
               insecure_text="Esta página não usa HTTPS (sem criptografia). Abrir mesmo assim?",
               err_title="Não foi possível carregar a página",
               err_text="Verifique sua conexão com a Internet, proxy/firewall, o relógio do sistema e o endereço."),
    "nl": dict(back="Terug", forward="Vooruit", reload="Vernieuwen", stop="Stoppen",
               home="Startpagina", new_tab="Nieuw tabblad (Ctrl+T)", close_tab="Tabblad sluiten",
               go="Ga", tab="Tabblad", url_ph="Voer een adres of zoekterm in …",
               start_ph="Zoek met Google of voer een adres in …",
               light="Lichte modus", dark="Donkere modus", dl_title="Download opslaan",
               cert_title="Beveiligingswaarschuwing",
               cert_text="Ongeldig certificaat – pagina geblokkeerd:",
               insecure_title="Onveilige verbinding",
               insecure_text="Deze pagina gebruikt geen HTTPS (onversleuteld). Toch openen?",
               err_title="Pagina kon niet worden geladen",
               err_text="Controleer je internetverbinding, proxy/firewall, systeemklok en het adres."),
    "pl": dict(back="Wstecz", forward="Dalej", reload="Odśwież", stop="Zatrzymaj",
               home="Strona główna", new_tab="Nowa karta (Ctrl+T)", close_tab="Zamknij kartę",
               go="Idź", tab="Karta", url_ph="Wpisz adres lub wyszukiwane hasło …",
               start_ph="Szukaj w Google lub wpisz adres …",
               light="Tryb jasny", dark="Tryb ciemny", dl_title="Zapisz pobrany plik",
               cert_title="Ostrzeżenie dotyczące bezpieczeństwa",
               cert_text="Nieprawidłowy certyfikat – strona zablokowana:",
               insecure_title="Połączenie niezabezpieczone",
               insecure_text="Ta strona nie używa HTTPS (brak szyfrowania). Otworzyć mimo to?",
               err_title="Nie można załadować strony",
               err_text="Sprawdź połączenie z internetem, proxy/zaporę, zegar systemowy i adres."),
    "ru": dict(back="Назад", forward="Вперёд", reload="Обновить", stop="Остановить",
               home="Домашняя страница", new_tab="Новая вкладка (Ctrl+T)", close_tab="Закрыть вкладку",
               go="Перейти", tab="Вкладка", url_ph="Введите адрес или поисковый запрос …",
               start_ph="Искать в Google или ввести адрес …",
               light="Светлая тема", dark="Тёмная тема", dl_title="Сохранить загрузку",
               cert_title="Предупреждение безопасности",
               cert_text="Недействительный сертификат – страница заблокирована:",
               insecure_title="Небезопасное соединение",
               insecure_text="Эта страница не использует HTTPS (без шифрования). Всё равно открыть?",
               err_title="Не удалось загрузить страницу",
               err_text="Проверьте подключение к интернету, прокси/брандмауэр, системные часы и адрес."),
    "ja": dict(back="戻る", forward="進む", reload="再読み込み", stop="停止", home="ホーム",
               new_tab="新しいタブ (Ctrl+T)", close_tab="タブを閉じる", go="移動", tab="タブ",
               url_ph="アドレスまたは検索語を入力 …", start_ph="Googleで検索、またはアドレスを入力 …",
               light="ライトモード", dark="ダークモード", dl_title="ダウンロードを保存",
               cert_title="セキュリティ警告", cert_text="無効な証明書 – ページをブロックしました:",
               insecure_title="安全でない接続",
               insecure_text="このページはHTTPSを使用していません（暗号化なし）。それでも開きますか？",
               err_title="ページを読み込めませんでした",
               err_text="インターネット接続、プロキシ/ファイアウォール、システム時刻、アドレスを確認してください。"),
    "zh": dict(back="后退", forward="前进", reload="刷新", stop="停止", home="主页",
               new_tab="新标签页 (Ctrl+T)", close_tab="关闭标签页", go="前往", tab="标签页",
               url_ph="输入网址或搜索词 …", start_ph="使用 Google 搜索或输入网址 …",
               light="浅色模式", dark="深色模式", dl_title="保存下载",
               cert_title="安全警告", cert_text="证书无效 – 页面已被阻止：",
               insecure_title="不安全的连接",
               insecure_text="此页面未使用 HTTPS（未加密）。仍要打开吗？",
               err_title="无法加载页面", err_text="请检查网络连接、代理/防火墙、系统时间和网址。"),
    "ko": dict(back="뒤로", forward="앞으로", reload="새로고침", stop="중지", home="홈",
               new_tab="새 탭 (Ctrl+T)", close_tab="탭 닫기", go="이동", tab="탭",
               url_ph="주소 또는 검색어 입력 …", start_ph="Google로 검색하거나 주소 입력 …",
               light="라이트 모드", dark="다크 모드", dl_title="다운로드 저장",
               cert_title="보안 경고", cert_text="잘못된 인증서 – 페이지가 차단되었습니다:",
               insecure_title="안전하지 않은 연결",
               insecure_text="이 페이지는 HTTPS를 사용하지 않습니다(암호화되지 않음). 그래도 여시겠습니까?",
               err_title="페이지를 불러올 수 없습니다",
               err_text="인터넷 연결, 프록시/방화벽, 시스템 시간 및 주소를 확인하세요."),
    "hu": dict(back="Vissza", forward="Előre", reload="Újratöltés", stop="Leállítás", home="Kezdőlap",
               new_tab="Új lap (Ctrl+T)", close_tab="Lap bezárása", go="Indítás", tab="Lap",
               url_ph="Cím vagy keresési kifejezés megadása …",
               start_ph="Keresés a Google-lal vagy cím megadása …",
               light="Világos mód", dark="Sötét mód", dl_title="Letöltés mentése",
               cert_title="Biztonsági figyelmeztetés",
               cert_text="Érvénytelen tanúsítvány – az oldal blokkolva:",
               insecure_title="Nem biztonságos kapcsolat",
               insecure_text="Ez az oldal nem használ HTTPS-t (nem titkosított). Megnyitja mindenképp?",
               err_title="Az oldal nem tölthető be",
               err_text="Ellenőrizze az internetkapcsolatot, a proxy/tűzfalat, a rendszerórát és a címet."),
}


def tr(key: str) -> str:
    return TEXTS.get(LANG, TEXTS["en"]).get(key) or TEXTS["en"][key]


# ----------------------------------------------------------------- Einstellungen
def load_settings() -> dict:
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_settings(data: dict):
    try:
        SETTINGS_FILE.write_text(json.dumps(data), encoding="utf-8")
    except Exception:
        pass


# ----------------------------------------------------------------- Bild / Startseite
def find_image(stem: str) -> Path | None:
    for ext in (".jpeg", ".jpg", ".png", ".webp"):
        p = BASE_DIR / f"{stem}{ext}"
        if p.is_file():
            return p
    return None


IMAGES = {
    "dark": find_image("secure_browser"),
    "light": find_image("secure_browser_hell") or find_image("secure_browser"),
}


def image_as_base64(path: Path, max_width: int = 1600) -> str | None:
    img = QImage(str(path))
    if img.isNull():
        return None
    if img.width() > max_width:
        img = img.scaledToWidth(max_width, Qt.TransformationMode.SmoothTransformation)
    data = QByteArray()
    buf = QBuffer(data)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    img.save(buf, "JPEG", 85)
    buf.close()
    return base64.b64encode(data.data()).decode()


def build_start_page(theme: str = "dark") -> str:
    path = IMAGES.get(theme) or IMAGES.get("dark")
    b64 = image_as_base64(path) if path else None
    bg = f"url(data:image/jpeg;base64,{b64})" if b64 else "none"
    if theme == "light":
        base, field, border, text, ph, glow = ("#eef3f8", "rgba(255,255,255,.88)", "rgba(47,125,246,.5)",
                                               "#1b2a41", "#5b6f8a", "rgba(47,125,246,.45)")
    else:
        base, field, border, text, ph, glow = ("#1a2c42", "rgba(15,30,50,.72)", "rgba(120,190,255,.6)",
                                               "#ffffff", "#9fc3e6", "rgba(90,176,255,.6)")
    return f"""<!doctype html><html lang="{LANG}"><head><meta charset="utf-8">
<style>
html,body{{margin:0;height:100%;}}
body{{background:{base} {bg} center / contain no-repeat;
      font-family:Segoe UI,Arial,sans-serif;}}
form{{position:fixed;top:6%;left:50%;transform:translateX(-50%);width:min(640px,86%);}}
input{{width:100%;box-sizing:border-box;padding:14px 20px;font-size:17px;color:{text};
      background:{field};border:1px solid {border};
      border-radius:28px;outline:none;}}
input::placeholder{{color:{ph};}}
input:focus{{border-color:#4da3ff;box-shadow:0 0 12px {glow};}}
</style></head><body>
<form action="https://www.google.com/search" method="get">
<input name="q" placeholder="{tr("start_ph")}" autofocus autocomplete="off">
<input type="hidden" name="hl" value="{LANG}">
</form></body></html>"""


# ----------------------------------------------------------------- Icons
ICONS = {
    "back": '<path d="M19 12H5M12 19l-7-7 7-7"/>',
    "forward": '<path d="M5 12h14M12 5l7 7-7 7"/>',
    "reload": '<path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/>',
    "stop": '<path d="M18 6 6 18M6 6l12 12"/>',
    "close": '<path d="M18 6 6 18M6 6l12 12"/>',
    "home": '<path d="M3 11l9-8 9 8"/><path d="M5 10v10h14V10"/>',
    "go": '<path d="M5 12h14M12 5l7 7-7 7"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "lock": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    "unlock": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 7.5-2"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4'
           'M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    "moon": '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
}


@lru_cache(maxsize=None)
def svg_icon(name: str, color: str = "#cfe3ff", size: int = 24) -> QIcon:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
           f'stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
           f'{ICONS[name]}</svg>')
    renderer = QSvgRenderer(QByteArray(svg.encode()))
    pm = QPixmap(size * 3, size * 3)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    renderer.render(p)
    p.end()
    return QIcon(pm)


def make_app_icon(theme: str = "dark") -> QIcon:
    path = IMAGES.get(theme) or IMAGES.get("dark")
    if path:
        pm = QPixmap(str(path))
        if not pm.isNull():
            return QIcon(pm)
    pm = QPixmap(64, 64)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#1a73e8"))
    p.drawEllipse(2, 2, 60, 60)
    p.setPen(QPen(QColor("white"), 3))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawEllipse(14, 14, 36, 36)
    p.drawEllipse(26, 14, 12, 36)
    p.drawLine(14, 32, 50, 32)
    p.end()
    return QIcon(pm)


# ----------------------------------------------------------------- Themes
THEMES = {
    "dark": dict(bg="#0f1b2d", panel="#16263d", hover="#1e3350", press="#2a4670", text="#e8f1ff",
                 muted="#8fa9c9", border="#2a4263", tab="#16263d", tab_sel="#1f3a5f",
                 tab_text="#b9cde8", tab_hover="#1b3150", icon="#cfe3ff"),
    "light": dict(bg="#f3f6fb", panel="#ffffff", hover="#e3ebf7", press="#d2dff2", text="#1b2a41",
                  muted="#5b6f8a", border="#c9d6e8", tab="#e6edf8", tab_sel="#ffffff",
                  tab_text="#3c5070", tab_hover="#dbe5f4", icon="#2b3f5e"),
}

STYLE = Template("""
QMainWindow { background:$bg; }
QToolBar { background:$bg; border:none; spacing:6px; padding:6px 8px; }
QToolButton { background:transparent; border:none; border-radius:10px; padding:7px; }
QToolButton:hover { background:$hover; }
QToolButton:pressed { background:$press; }
QLineEdit { background:$panel; color:$text; border:1px solid $border; border-radius:17px;
            padding:8px 14px; font-size:14px; selection-background-color:#3b82f6; }
QLineEdit:focus { border:1px solid #4da3ff; }
QPushButton#go { background:#2f7df6; color:white; border:none; border-radius:17px;
                 padding:8px 18px; font-weight:600; font-size:14px; }
QPushButton#go:hover { background:#4a8ff8; }
QPushButton#go:pressed { background:#2565c9; }
QTabWidget::pane { border:none; }
QTabBar { background:$bg; }
QTabBar::tab { background:$tab; color:$tab_text; padding:8px 8px 8px 14px; margin-right:3px;
               border-top-left-radius:10px; border-top-right-radius:10px;
               min-width:110px; max-width:220px; }
QTabBar::tab:selected { background:$tab_sel; color:$text; }
QTabBar::tab:hover:!selected { background:$tab_hover; }
QStatusBar { background:$bg; color:$muted; }
QToolButton#plus { background:transparent; border:none; border-radius:14px; padding:0; }
QToolButton#plus:hover { background:$hover; }
QToolButton#tabclose { background:transparent; border:none; border-radius:10px; padding:0; }
QToolButton#tabclose:hover { background:$press; }
""")


# ----------------------------------------------------------------- Profil / Seite
def make_profile(settings: dict) -> QWebEngineProfile:
    profile = QWebEngineProfile(QApplication.instance())   # ohne Name = Off-the-Record
    profile.setHttpAcceptLanguage(accept_language())
    s = profile.settings()
    A = QWebEngineSettings.WebAttribute
    s.setAttribute(A.PluginsEnabled, False)
    s.setAttribute(A.LocalContentCanAccessRemoteUrls, False)
    s.setAttribute(A.LocalContentCanAccessFileUrls, False)
    s.setAttribute(A.AllowRunningInsecureContent, False)
    s.setAttribute(A.ScreenCaptureEnabled, False)
    s.setAttribute(A.JavascriptCanAccessClipboard, False)
    security.harden(profile, settings)
    profile.downloadRequested.connect(security.handle_download)
    return profile


class SecurePage(QWebEnginePage):
    def __init__(self, profile, browser):
        super().__init__(profile, browser)
        self.browser = browser
        self.internal = False   # nächste Navigation ist eine eigene Seite
        self.blocked = False
        if hasattr(self, "permissionRequested"):
            self.permissionRequested.connect(lambda perm: security.ask_permission(browser, perm))
        else:
            self.featurePermissionRequested.connect(
                lambda url, feat: self.setFeaturePermission(
                    url, feat, QWebEnginePage.PermissionPolicy.PermissionDeniedByUser))
        self.certificateError.connect(self.on_cert_error)

    def on_cert_error(self, error):
        error.rejectCertificate()
        security.log("Zertifikatsfehler", error.url())
        QMessageBox.warning(
            self.browser, tr("cert_title"),
            f"{tr('cert_text')}\n{error.url().host()}\n\n{error.description()}")

    def javaScriptConsoleMessage(self, level, message, line, source):
        pass  # Meldungen der Webseiten ausblenden

    def createWindow(self, _type):
        return self.browser.add_tab().page()

    def load_html(self, html):
        self.internal = True
        self.setHtml(html, QUrl("about:blank"))

    def acceptNavigationRequest(self, url, nav_type, is_main_frame):
        allowed = security.check_navigation(self, url, is_main_frame)
        if is_main_frame:
            self.blocked = not allowed
        return allowed and super().acceptNavigationRequest(url, nav_type, is_main_frame)


# ----------------------------------------------------------------- Tab-Leiste mit "+"
class NewTabBar(QTabBar):
    """Tab-Leiste mit "+"-Button direkt hinter dem letzten Tab."""

    def __init__(self):
        super().__init__()
        self.setExpanding(False)
        self.setElideMode(Qt.TextElideMode.ElideRight)
        self.plus = QToolButton(self)
        self.plus.setObjectName("plus")
        self.plus.setCursor(Qt.CursorShape.PointingHandCursor)
        self.plus.setToolTip(tr("new_tab"))
        self.plus.setFixedSize(28, 28)
        self.plus.setIconSize(QSize(16, 16))
        self.place_plus()

    def tabLayoutChange(self):
        super().tabLayoutChange()
        self.place_plus()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.place_plus()

    def place_plus(self):
        if not hasattr(self, "plus"):  # Qt ruft das schon während __init__ auf
            return
        n = self.count()
        x = self.tabRect(n - 1).right() + 8 if n else 4
        x = min(x, max(self.width() - 32, 0))
        self.plus.move(x, (self.height() - self.plus.height()) // 2)
        self.plus.raise_()


class Tabs(QTabWidget):
    def __init__(self):
        super().__init__()
        self.new_bar = NewTabBar()
        self.setTabBar(self.new_bar)
        self.setDocumentMode(True)


# ----------------------------------------------------------------- Titelleiste (Windows)
def set_titlebar(win, dark: bool, color_hex: str):
    """Färbt die Fenster-Titelleiste (Windows 10/11). Auf Linux/macOS folgt sie dem System."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        hwnd = int(win.winId())
        dwm = ctypes.windll.dwmapi
        val = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):                       # Dunkelmodus der Titelleiste
            dwm.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val), ctypes.sizeof(val))
        c = QColor(color_hex)
        colorref = ctypes.c_int(c.red() | (c.green() << 8) | (c.blue() << 16))
        dwm.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(colorref), ctypes.sizeof(colorref))  # Win11: Farbe
        txt = QColor("#e8f1ff" if dark else "#1b2a41")
        txtref = ctypes.c_int(txt.red() | (txt.green() << 8) | (txt.blue() << 16))
        dwm.DwmSetWindowAttribute(hwnd, 36, ctypes.byref(txtref), ctypes.sizeof(txtref))      # Win11: Text
    except Exception:
        pass


# ----------------------------------------------------------------- Hauptfenster
class Browser(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Secure Browser")
        self.setWindowIcon(make_app_icon())
        self.resize(1280, 800)
        self.settings = load_settings()
        security.apply_proxy(self.settings)
        self.profile = make_profile(self.settings)
        self.http_allowed = set()
        security.on_event(lambda text: self.statusBar().showMessage(text, 5000))
        self._start_cache = {}
        self.theme = self.settings.get("theme", "dark")
        self.lock_state = "search"
        self.nav_actions = {}

        self.tabs = Tabs()
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self.on_tab_changed)
        self.tabs.tabBar().setDrawBase(False)
        self.tabs.tabBar().setAutoFillBackground(True)
        self.tabs.new_bar.plus.clicked.connect(lambda: self.add_tab(start=True))
        self.setCentralWidget(self.tabs)

        bar = QToolBar()
        bar.setMovable(False)
        bar.setIconSize(QSize(22, 22))
        self.addToolBar(bar)

        def add_action(icon_name, tip, slot):
            act = QAction(self)
            act.setToolTip(tip)
            act.triggered.connect(lambda: slot())
            bar.addAction(act)
            self.nav_actions[icon_name] = act
            return act

        add_action("back", tr("back"), lambda: self.view().back())
        add_action("forward", tr("forward"), lambda: self.view().forward())
        add_action("reload", tr("reload"), lambda: self.view().reload())
        add_action("stop", tr("stop"), lambda: self.view().stop())
        add_action("home", tr("home"), self.go_home)

        self.urlbar = QLineEdit()
        self.urlbar.setPlaceholderText(tr("url_ph"))
        self.urlbar.setClearButtonEnabled(True)
        self.lock_action = self.urlbar.addAction(QIcon(), QLineEdit.ActionPosition.LeadingPosition)
        self.urlbar.returnPressed.connect(self.navigate)
        bar.addWidget(self.urlbar)

        self.go_button = QPushButton("  " + tr("go"))
        self.go_button.setObjectName("go")
        self.go_button.setIconSize(QSize(18, 18))
        self.go_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.go_button.clicked.connect(self.navigate)
        bar.addWidget(self.go_button)

        self.theme_action = QAction(self)
        self.theme_action.triggered.connect(self.toggle_theme)
        bar.addAction(self.theme_action)

        for key, slot in (("Ctrl+T", lambda: self.add_tab(start=True)),
                          ("Ctrl+W", lambda: self.close_tab(self.tabs.currentIndex())),
                          ("Ctrl+Shift+Del", security.clear_log),
                          ("Ctrl+L", lambda: (self.urlbar.setFocus(), self.urlbar.selectAll()))):
            act = QAction(self)
            act.setShortcut(QKeySequence(key))
            act.triggered.connect(lambda _=False, s=slot: s())
            self.addAction(act)

        self.apply_theme(self.theme)
        self.add_tab(start=True)
        settings_ui.install(self)

    def closeEvent(self, e):
        security.wipe(self.profile)
        while self.tabs.count():            # Seiten vor dem Profil freigeben
            w = self.tabs.widget(0)
            self.tabs.removeTab(0)
            w.page().deleteLater()
            w.deleteLater()
        super().closeEvent(e)

    # --- Theme
    def toggle_theme(self):
        self.apply_theme("light" if self.theme == "dark" else "dark")
        self.settings["theme"] = self.theme
        save_settings(self.settings)

    def apply_theme(self, name):
        self.theme = name
        c = THEMES[name]
        self.setWindowIcon(make_app_icon(name))
        QApplication.instance().setWindowIcon(make_app_icon(name))
        for i in range(self.tabs.count()):          # offene Startseiten im neuen Look
            v = self.tabs.widget(i)
            if getattr(v, "is_start", False):
                v.page().load_html(self.start_page())
        self.setStyleSheet(STYLE.substitute(c))
        for icon_name, act in self.nav_actions.items():
            act.setIcon(svg_icon(icon_name, c["icon"]))
        self.go_button.setIcon(svg_icon("go", "#ffffff", 18))
        self.theme_action.setIcon(svg_icon("sun" if name == "dark" else "moon", c["icon"]))
        self.theme_action.setToolTip(tr("light") if name == "dark" else tr("dark"))
        self.set_lock(self.lock_state)
        self.tabs.new_bar.plus.setIcon(svg_icon("plus", c["icon"], 16))
        tb = self.tabs.tabBar()
        for i in range(tb.count()):
            box = tb.tabButton(i, QTabBar.ButtonPosition.RightSide)
            b = box.findChild(QToolButton) if box else None
            if b:
                b.setIcon(svg_icon("close", c["muted"], 12))
        # Tab-Leiste (auch der freie Bereich rechts neben den Tabs) einfärben
        pal = self.tabs.tabBar().palette()
        pal.setColor(QPalette.ColorRole.Window, QColor(c["bg"]))
        self.tabs.tabBar().setPalette(pal)
        set_titlebar(self, name == "dark", c["bg"])
        # Webseiten ebenfalls abdunkeln (benötigt Qt 6.7+, sonst wird es ignoriert)
        attr = getattr(QWebEngineSettings.WebAttribute, "ForceDarkMode", None)
        if attr is not None:
            self.profile.settings().setAttribute(attr, name == "dark")

    def showEvent(self, e):
        super().showEvent(e)
        set_titlebar(self, self.theme == "dark", THEMES[self.theme]["bg"])

    def set_lock(self, state):
        self.lock_state = state
        colors = {"lock": "#4ade80", "unlock": "#fb923c", "search": THEMES[self.theme]["muted"]}
        self.lock_action.setIcon(svg_icon(state, colors[state], 18))

    # --- Tabs
    def view(self) -> QWebEngineView:
        return self.tabs.currentWidget()

    def start_page(self) -> str:
        if self.theme not in self._start_cache:
            self._start_cache[self.theme] = build_start_page(self.theme)
        return self._start_cache[self.theme]

    def go_home(self):
        self.view().is_start = True
        self.view().page().load_html(self.start_page())

    def add_tab(self, url=None, start=False):
        view = QWebEngineView()
        view.setPage(SecurePage(self.profile, self))
        view.tab_no = self.free_tab_number()
        i = self.tabs.addTab(view, f"{tr('tab')} {view.tab_no}")
        self.tabs.setCurrentIndex(i)
        btn = QToolButton()
        btn.setObjectName("tabclose")
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setToolTip(tr("close_tab"))
        btn.setFixedSize(20, 20)
        btn.setIconSize(QSize(12, 12))
        btn.setIcon(svg_icon("close", THEMES[self.theme]["muted"], 12))
        btn.clicked.connect(lambda _=False, v=view: self.close_tab(self.tabs.indexOf(v)))
        box = QWidget()
        lay = QHBoxLayout(box)
        lay.setContentsMargins(4, 0, 10, 0)   # Abstand zum rechten Tab-Rand
        lay.addWidget(btn)
        self.tabs.tabBar().setTabButton(i, QTabBar.ButtonPosition.RightSide, box)
        view.titleChanged.connect(lambda _t, v=view: self.refresh_tab_title(v))
        view.iconChanged.connect(lambda ic, v=view: self.tabs.setTabIcon(self.tabs.indexOf(v), ic))
        view.urlChanged.connect(lambda u, v=view: (self.show_url(u, v), self.refresh_tab_title(v)))
        view.loadFinished.connect(lambda ok, v=view: self.on_loaded(ok, v))
        view.is_start = False
        if start:
            view.is_start = True
            view.page().load_html(self.start_page())
        elif url:
            view.setUrl(url)
        return view

    def free_tab_number(self) -> int:
        used = {getattr(self.tabs.widget(i), "tab_no", 0) for i in range(self.tabs.count())}
        n = 1
        while n in used:
            n += 1
        return n

    def refresh_tab_title(self, view):
        i = self.tabs.indexOf(view)
        if i < 0:
            return
        t = view.title()
        if view.url().scheme() in ("http", "https") and t and not t.startswith(("about:", "data:")):
            label = t[:25]
        else:
            label = f"{tr('tab')} {view.tab_no}"   # Startseite -> "Tab 1", "Tab 2", ...
        self.tabs.setTabText(i, label)

    def show_url(self, url, view):
        if url.scheme() in ("http", "https"):
            view.is_start = False
        if view is not self.view():
            return
        scheme = url.scheme()
        text = url.toString() if scheme in ("http", "https") else ""
        if self.urlbar.text() != text and not self.urlbar.hasFocus():
            self.urlbar.setText(text)
        state = {"https": "lock", "http": "unlock"}.get(scheme, "search")
        if state != self.lock_state:
            self.set_lock(state)

    def on_loaded(self, ok, view):
        if not ok and not view.page().blocked:
            view.page().load_html(
                f"<body style='font-family:sans-serif'><h2>{tr('err_title')}</h2>"
                f"<p>{tr('err_text')}</p></body>")

    def close_tab(self, i):
        if self.tabs.count() > 1:
            w = self.tabs.widget(i)
            self.tabs.removeTab(i)
            w.deleteLater()
        else:
            self.close()

    def on_tab_changed(self, _):
        if self.view():
            self.show_url(self.view().url(), self.view())

    def navigate(self):
        text = self.urlbar.text().strip()
        if not text:
            return
        if " " in text or ("." not in text and "://" not in text and "localhost" not in text):
            url = QUrl(SEARCH + quote_plus(text) + f"&hl={LANG}")
        elif "://" not in text:
            url = QUrl("https://" + text)
        else:
            url = QUrl(text)
        self.view().setUrl(url)


def install_qt_translations(app):
    """Qt-eigene Texte (Dialog-Buttons wie Ja/Nein usw.) in der Systemsprache."""
    try:
        path = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
        for name in ("qtbase", "qt"):
            t = QTranslator(app)
            if t.load(QLocale.system(), name, "_", path):
                app.installTranslator(t)
    except Exception:
        pass


def configure_rendering():
    """Gegen Flackern: Chromium-GPU-Compositing aus (muss VOR QApplication passieren)."""
    flags = ["--disable-gpu-compositing"]
    if "--software" in sys.argv:           # Notfall-Modus: komplett ohne GPU
        sys.argv.remove("--software")
        flags = ["--disable-gpu", "--disable-gpu-compositing"]
    flags.append("--log-level=3")           # Chromium-interne GPU-Meldungen ausblenden
    flags.append(f"--lang={LANGS[0]}")      # Sprache von Chromium/Websites (navigator.language)
    old = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "")
    os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = (old + " " + " ".join(flags)).strip()
    QApplication.setAttribute(Qt.ApplicationAttribute.AA_ShareOpenGLContexts)


if __name__ == "__main__":
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("secure.browser.app")
        except Exception:
            pass
    configure_rendering()
    security.keep_sandbox()
    app = QApplication(sys.argv)
    install_qt_translations(app)
    app.setStyle("Fusion")  # einheitliches Aussehen auf allen Systemen
    app.setWindowIcon(make_app_icon())
    print(f"Sprache: {LANG} (System: {LANGS})")
    if IMAGES["dark"] is None:
        print(f"Hinweis: secure_browser.jpeg nicht gefunden in {BASE_DIR}")
    win = Browser()
    win.show()
    sys.exit(app.exec())