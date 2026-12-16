"""Einmal nach apply_patch.py ausführen: fügt das Einstellungsfenster ein."""
from pathlib import Path

src = Path(__file__).resolve().parent / "secure_browser.py"
c = src.read_text(encoding="utf-8")
old = "        self.apply_theme(self.theme)\n        self.add_tab(start=True)\n"
if "import settings_ui" in c:
    raise SystemExit("Schon angepasst.")
if c.count("import security\n") != 1 or c.count(old) != 1:
    raise SystemExit("Stelle nicht gefunden. Zuerst apply_patch.py ausführen.")
c = c.replace("import security\n", "import security\nimport settings_ui\n")
src.write_text(c.replace(old, old + "        settings_ui.install(self)\n"), encoding="utf-8")
print("Fertig.")
