"""Keep the tutorial reachable from the README and the app."""

from __future__ import annotations

from pathlib import Path

from osint_kit.guide import TUTORIAL_URL, no_export_message

ROOT = Path(__file__).resolve().parents[1]


def test_tutorial_exists_and_matches_in_app_link() -> None:
    tutorial = (ROOT / "TUTORIAL.md").read_text(encoding="utf-8")
    assert "osint-kit me" in tutorial
    assert "Accounts Center" in tutorial
    assert TUTORIAL_URL.endswith("/TUTORIAL.md")
    assert TUTORIAL_URL in no_export_message()
    assert "TUTORIAL.md" in (ROOT / "README.md").read_text(encoding="utf-8")
