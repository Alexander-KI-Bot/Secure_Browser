============================================================
                         DEUTSCH
============================================================

Achtung:
    Python muss installiert sein.

Sicherer Mini-Browser (PyQt6 + Chromium/QtWebEngine)

Sicherheitsfunktionen:

    Privates Profil:
        Cookies, Cache und Verlauf werden nicht dauerhaft auf der Festplatte gespeichert.

    HTTPS als Standard:
        Bei unverschlüsselten HTTP-Seiten wird eine Warnung angezeigt.

    Zertifikate:
        Ungültige oder gefälschte Zertifikate werden blockiert.

    Berechtigungen:
        Kamera, Mikrofon und Standort sind standardmäßig verweigert.

    Plugins und Zugriffe:
        Plugins, Bildschirmaufnahme und Zugriff auf lokale Dateien sind deaktiviert.

    Downloads:
        Jeder Download benötigt deine Bestätigung.

    Navigation:
        Nur HTTP und HTTPS sind erlaubt.

Installation:
    pip install -U PyQt6 PyQt6-WebEngine
    pip install pytest

Start:
    python secure_browser.py

Falls eine Website wegen der GPU flackert:
    python secure_browser.py --software

Bestimmte Sprache beim Start auswählen:
    python secure_browser.py --ui-lang=hu    <- Ungarisch
    python secure_browser.py --ui-lang=en    <- Englisch
    python secure_browser.py --ui-lang=de    <- Deutsch

Ordnerinhalt (alles im selben Ordner, läuft unter Windows/Linux/macOS):
    secure_browser.py
    secure_browser.jpeg       <- Fenster-Icon + Hintergrund der Startseite
    secure_browser_hell.jpeg  <- Helles Fenster-Icon + heller Hintergrund der Startseite


------------------------------------------------------------
------------------------------------------------------------


                         ENGLISH


------------------------------------------------------------
------------------------------------------------------------

Attention:
    Python must be installed.

Secure Mini Browser (PyQt6 + Chromium/QtWebEngine)

Security features:

    Private profile:
        Cookies, cache and browsing history are not permanently stored on the hard drive.

    HTTPS by default:
        A warning is displayed when visiting unencrypted HTTP websites.

    Certificates:
        Invalid or forged certificates are blocked.

    Permissions:
        Camera, microphone and location access are denied by default.

    Plugins and access:
        Plugins, screen capture and access to local files are disabled.

    Downloads:
        Every download requires your confirmation.

    Navigation:
        Only HTTP and HTTPS are allowed.

Installation:
    pip install -U PyQt6 PyQt6-WebEngine
    pip install pytest

Start:
    python secure_browser.py

If a website flickers due to GPU issues:
    python secure_browser.py --software

Select a specific language at startup:
    python secure_browser.py --ui-lang=hu    <- Hungarian
    python secure_browser.py --ui-lang=en    <- English
    python secure_browser.py --ui-lang=de    <- German

Folder contents (all files in the same folder, runs on Windows/Linux/macOS):
    secure_browser.py
    secure_browser.jpeg       <- Window icon + homepage background
    secure_browser_hell.jpeg  <- Light window icon + light homepage background


------------------------------------------------------------
------------------------------------------------------------


                         MAGYAR


------------------------------------------------------------
------------------------------------------------------------

Figyelem:
    A Python telepítése szükséges.

Biztonságos Mini Böngésző (PyQt6 + Chromium/QtWebEngine)

Biztonsági funkciók:

    Privát profil:
        A sütik, a gyorsítótár és a böngészési előzmények nem kerülnek tartósan a merevlemezre.

    HTTPS alapértelmezés szerint:
        Titkosítatlan HTTP-oldalak megnyitásakor figyelmeztetés jelenik meg.

    Tanúsítványok:
        Az érvénytelen vagy hamisított tanúsítványok blokkolva vannak.

    Jogosultságok:
        A kamera, a mikrofon és a helymeghatározás alapértelmezés szerint le van tiltva.

    Bővítmények és hozzáférések:
        A bővítmények, a képernyőrögzítés és a helyi fájlokhoz való hozzáférés le van tiltva.

    Letöltések:
        Minden letöltéshez a felhasználó jóváhagyása szükséges.

    Navigáció:
        Kizárólag HTTP- és HTTPS-kapcsolatok engedélyezettek.

Telepítés:
    pip install -U PyQt6 PyQt6-WebEngine
    pip install pytest

Indítás:
    python secure_browser.py

Ha egy weboldal GPU-problémák miatt villog:
    python secure_browser.py --software

Nyelv kiválasztása indításkor:
    python secure_browser.py --ui-lang=hu    <- Magyar
    python secure_browser.py --ui-lang=en    <- Angol
    python secure_browser.py --ui-lang=de    <- Német

Mappatartalom (minden fájl ugyanabban a mappában, Windows/Linux/macOS rendszereken fut):
    secure_browser.py
    secure_browser.jpeg       <- Ablakikon + a kezdőoldal háttere
    secure_browser_hell.jpeg  <- Világos ablakikon + világos kezdőoldali háttér


============================================================
                           END
============================================================