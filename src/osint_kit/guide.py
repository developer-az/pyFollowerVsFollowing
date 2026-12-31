"""The short "how to get your Instagram export" steps shared by the CLI and both TUIs."""

from __future__ import annotations

EXPORT_STEPS: tuple[str, ...] = (
    "Open Instagram > Accounts Center > Your information and permissions > "
    "Export your information > Create export.",
    "Pick only 'Followers and following' (HTML or JSON), date range All time.",
    "When Instagram says it is ready, download the ZIP to your Downloads folder.",
    "Run: osint-kit me",
)

TUTORIAL_URL = "https://github.com/developer-az/pyFollowerVsFollowing/blob/main/TUTORIAL.md"


def numbered_steps(indent: str = "  ") -> str:
    """The export steps as a numbered list, one per line."""
    return "\n".join(f"{indent}{index}. {step}" for index, step in enumerate(EXPORT_STEPS, start=1))


def no_export_message() -> str:
    """What ``osint-kit me`` prints when no export was found."""
    return (
        "No Instagram export found in this folder, Downloads, or Desktop.\n"
        + numbered_steps()
        + "\nOr point at an existing export: osint-kit me --path PATH"
        + f"\nFull walkthrough: {TUTORIAL_URL}"
    )


__all__ = ["EXPORT_STEPS", "TUTORIAL_URL", "no_export_message", "numbered_steps"]
