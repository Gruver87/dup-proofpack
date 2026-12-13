"""Console UX markers — chrome kit + ProofPack actions (never PASS)."""

from __future__ import annotations

import unittest
from pathlib import Path

STATIC = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "proofpack"
    / "dashboard"
    / "static"
    / "index.html"
)


class ConsoleUxTests(unittest.TestCase):
    def test_console_has_shell_and_proofpack_actions(self) -> None:
        html = STATIC.read_text(encoding="utf-8")
        self.assertIn('translate="no"', html)
        self.assertIn("setLang", html)
        self.assertIn("btn_open", html)
        self.assertIn("data-theme-set", html)
        self.assertIn('data-lang="es"', html)
        self.assertIn("tickClocks", html)
        self.assertIn("apiHeaders", html)
        self.assertIn("X-ProofPack-Token", html)
        self.assertIn("helpPanel", html)
        self.assertIn("/api/browse-file", html)
        self.assertIn("/api/require", html)
        self.assertIn("requireGate", html)
        self.assertIn("ready=false", html)
        self.assertIn('"ru"', html)
        self.assertNotIn("SILENT_GREEN", html)
        self.assertNotIn("faultline", html.lower())


if __name__ == "__main__":
    unittest.main()
