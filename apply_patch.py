import pathlib
here = pathlib.Path(__file__).resolve().parent
src = here / 'secure_browser.py'
c = src.read_text(encoding='utf-8')
if 'import security' in c:
    raise SystemExit('Schon angepasst.')
original = c
def rep(old, new, n=1):
    global c
    assert c.count(old) == n, (old, c.count(old))
    c = c.replace(old, new)
def between(a, b, new):
    global c
    i, j = c.index(a), c.index(b)
    c = c[:i] + new + c[j:]

rep('    browser_setting.json\n', '    security.py\n    browser_settings.json\n')
rep('from PyQt6.QtCore import', 'import security\n\nfrom PyQt6.QtCore import')
between('def make_profile()', 'class SecurePage(', '''def make_profile(settings: dict) -> QWebEngineProfile:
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


''')
rep('''        self.browser = browser
        if hasattr''', '''        self.browser = browser
        self.internal = False   # nächste Navigation ist eine eigene Seite
        self.blocked = False
        if hasattr''')
rep('lambda perm: perm.deny())', 'lambda perm: security.ask_permission(browser, perm))')
rep('        error.rejectCertificate()\n', '        error.rejectCertificate()\n        security.log("Zertifikatsfehler", error.url())\n')
rep('        print("Zertifikatsfehler:", error.url().toString(), error.description())\n', '')
between('    def acceptNavigationRequest', '# ----------------------------------------------------------------- Tab-Leiste', '''    def load_html(self, html):
        self.internal = True
        self.setHtml(html, QUrl("about:blank"))

    def acceptNavigationRequest(self, url, nav_type, is_main_frame):
        allowed = security.check_navigation(self, url, is_main_frame)
        if is_main_frame:
            self.blocked = not allowed
        return allowed and super().acceptNavigationRequest(url, nav_type, is_main_frame)


''')
rep('.setHtml(self.start_page(), QUrl("about:blank"))', '.page().load_html(self.start_page())', 3)
rep('''        if not ok:
            view.setHtml(''', '''        if not ok and not view.page().blocked:
            view.page().load_html(''')
rep('''        self.profile = make_profile()
        self._start_cache = {}
        self.settings = load_settings()
''', '''        self.settings = load_settings()
        security.apply_proxy(self.settings)
        self.profile = make_profile(self.settings)
        self.http_allowed = set()
        security.on_event(lambda text: self.statusBar().showMessage(text, 5000))
        self._start_cache = {}
''')
rep('''                          ("Ctrl+L",''', '''                          ("Ctrl+Shift+Del", security.clear_log),
                          ("Ctrl+L",''')
between('        if url.scheme() == "http":\n            r =', '        self.view().setUrl(url)\n\n\ndef install', '')
rep('    # --- Theme\n', '''    def closeEvent(self, e):
        security.wipe(self.profile)
        while self.tabs.count():            # Seiten vor dem Profil freigeben
            w = self.tabs.widget(0)
            self.tabs.removeTab(0)
            w.page().deleteLater()
            w.deleteLater()
        super().closeEvent(e)

    # --- Theme
''')
# beim Schließen keine Reaktion auf leere Tab-Liste nötig
rep('    configure_rendering()\n    app', '    configure_rendering()\n    security.keep_sandbox()\n    app')
compile(c, str(src), 'exec')
(here / 'secure_browser_backup.py').write_text(original, encoding='utf-8')
src.write_text(c, encoding='utf-8')
print('Fertig. Backup: secure_browser_backup.py')
