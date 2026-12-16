

Achtung:
    Python muss installieret sein.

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

Start:         
    python secure_browser.py

Falls website wegen GPU flackert:  
    python secure_browser.py --software

bestimmte Sprache zum starten auswählen:
    python secure_browser.py --ui-lang=hu <- Ungarisch
    python secure_browser.py --ui-lang=eng <- Englisch
    python secure_browser.py --ui-lang=de <- Deutsch

Ordner-Inhalt (alles im selben Ordner, läuft unter Windows/Linux/macOS):
    secure_browser.py
    secure_browser.jpeg   <- Fenster-Icon + Hintergrund der Startseite
    secure_browser_hell.jpeg   <- Fenster-Icon Hell + Hintergrund Hell der Startseite Hell