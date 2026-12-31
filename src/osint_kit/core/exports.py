"""Find an Instagram export already on this machine, and read export zips.

The common case is "I downloaded my export and I do not remember which folder
it went into", so the interactive flow and ``osint-kit me`` look in the obvious
places and offer whatever they find instead of making the user type a path.
"""

from __future__ import annotations

import fnmatch
import os
import zipfile
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from osint_kit.core.errors import InputError

MAX_ZIP_ENTRY_BYTES = 64 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 256 * 1024 * 1024
_SKIP_DIRS = frozenset(
    {".git", ".venv", "node_modules", "__pycache__", "site-packages", "tests", "test", "fixtures"}
)


def export_patterns(label: str) -> tuple[str, str]:
    """Glob patterns for one side of an export, shared by folders and zips."""
    return (f"{label}*.html", f"{label}*.json")


@dataclass(frozen=True)
class ExportCandidate:
    """An export found on disk: a folder, or a zip archive.

    For an archive ``folder`` holds the archive path and ``followers`` and
    ``following`` are the archive itself, so one path can be handed to the
    loader for either side.
    """

    folder: Path
    followers: tuple[Path, ...]
    following: Path

    @property
    def label(self) -> str:
        return self.folder.name or str(self.folder)


def default_roots(home: Path | None = None, cwd: Path | None = None) -> list[Path]:
    """Places worth scanning, cheapest first."""
    home = home if home is not None else Path.home()
    roots = [cwd if cwd is not None else Path.cwd(), home / "Downloads", home / "Desktop"]
    return [root for root in roots if root.is_dir()]


def _walk_limited(root: Path, max_depth: int) -> Iterator[Path]:
    root = root.resolve()
    for current, dirs, _files in os.walk(root):
        path = Path(current)
        depth = len(path.relative_to(root).parts)
        dirs[:] = [name for name in dirs if not name.startswith(".") and name not in _SKIP_DIRS]
        if depth > max_depth:
            dirs[:] = []
            continue
        yield path


def _matches(folder: Path, patterns: Sequence[str]) -> tuple[Path, ...]:
    found: list[Path] = []
    for pattern in patterns:
        found.extend(sorted(folder.glob(pattern)))
    unique: dict[Path, None] = {}
    for path in found:
        unique.setdefault(path, None)
    return tuple(unique)


def _newest_mtime(paths: Sequence[Path]) -> float:
    newest = 0.0
    for path in paths:
        try:
            newest = max(newest, path.stat().st_mtime)
        except OSError:
            continue
    return newest


def match_export_entries(names: Iterable[str], *, label: str) -> tuple[str, ...]:
    """Zip entry names matching one side of an export, in stable order."""
    patterns = tuple(pattern.lower() for pattern in export_patterns(label))
    matched: list[str] = []
    for raw in names:
        name = raw.replace("\\", "/")
        if not name or name.endswith("/"):
            continue
        path = PurePosixPath(name)
        if path.is_absolute() or any(
            part in {"..", "__MACOSX"} or part.startswith(".") for part in path.parts
        ):
            continue
        if any(fnmatch.fnmatchcase(path.name.lower(), pattern) for pattern in patterns):
            matched.append(raw)
    return tuple(sorted(matched))


def zip_export_entries(archive: Path) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Matching followers/following entry names in a zip, or None if unreadable."""
    try:
        with zipfile.ZipFile(archive) as zf:
            names = zf.namelist()
    except (OSError, zipfile.BadZipFile):
        return None
    return (
        match_export_entries(names, label="followers"),
        match_export_entries(names, label="following"),
    )


def read_zip_exports(archive: Path, *, label: str) -> tuple[tuple[str, str], ...]:
    """Read matching export pages from a zip in memory; never extracts to disk."""
    try:
        with zipfile.ZipFile(archive) as zf:
            matches = match_export_entries(zf.namelist(), label=label)
            if not matches:
                raise InputError(f"no {label} export files found in: {archive}")
            results: list[tuple[str, str]] = []
            total = 0
            for name in matches:
                with zf.open(name) as handle:
                    data = handle.read(MAX_ZIP_ENTRY_BYTES + 1)
                if len(data) > MAX_ZIP_ENTRY_BYTES:
                    raise InputError(
                        f"{archive}!{name}: entry is larger than {MAX_ZIP_ENTRY_BYTES} bytes"
                    )
                total += len(data)
                if total > MAX_ZIP_TOTAL_BYTES:
                    raise InputError(
                        f"{archive}: export files exceed {MAX_ZIP_TOTAL_BYTES} bytes in total"
                    )
                try:
                    text = data.decode("utf-8-sig")
                except UnicodeDecodeError as exc:
                    raise InputError(f"{archive}!{name} is not valid UTF-8 text: {exc}") from exc
                results.append((name, text))
    except zipfile.BadZipFile as exc:
        raise InputError(f"could not read zip archive {archive}: {exc}") from exc
    except (OSError, RuntimeError) as exc:
        raise InputError(f"could not read zip archive {archive}: {exc}") from exc
    return tuple(results)


def find_exports(
    roots: Sequence[Path] | None = None, *, max_depth: int = 3, limit: int = 5
) -> list[ExportCandidate]:
    """Return up to ``limit`` exports found under ``roots``, newest first."""
    found: list[tuple[float, int, ExportCandidate]] = []
    seen: set[Path] = set()
    for root in roots if roots is not None else default_roots():
        if not root.is_dir():
            continue
        for folder in _walk_limited(root, max_depth):
            if folder not in seen:
                followers = _matches(folder, export_patterns("followers"))
                following = _matches(folder, export_patterns("following"))
                if followers and following:
                    seen.add(folder)
                    mtime = _newest_mtime([*followers, following[0]])
                    candidate = ExportCandidate(folder, followers, following[0])
                    found.append((mtime, len(found), candidate))
            try:
                archives = sorted(
                    {path for pattern in ("*.zip", "*.ZIP") for path in folder.glob(pattern)}
                )
            except OSError:
                archives = []
            for archive in archives:
                if archive.name.startswith(".") or archive in seen:
                    continue
                entries = zip_export_entries(archive)
                if entries is None:
                    continue
                zip_followers, zip_following = entries
                if not zip_followers or not zip_following:
                    continue
                seen.add(archive)
                mtime = _newest_mtime([archive])
                found.append((mtime, len(found), ExportCandidate(archive, (archive,), archive)))
    found.sort(key=lambda item: (-item[0], item[1]))
    return [candidate for _mtime, _order, candidate in found[:limit]]


__all__ = [
    "MAX_ZIP_ENTRY_BYTES",
    "MAX_ZIP_TOTAL_BYTES",
    "ExportCandidate",
    "default_roots",
    "export_patterns",
    "find_exports",
    "match_export_entries",
    "read_zip_exports",
    "zip_export_entries",
]
