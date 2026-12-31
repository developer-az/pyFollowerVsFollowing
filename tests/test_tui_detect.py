"""Discovering an Instagram export already on disk."""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

from osint_kit.tui.detect import ExportCandidate, default_roots, find_exports


def make_export(folder: Path, *, json_format: bool = False) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    if json_format:
        (folder / "followers_1.json").write_text("[]", encoding="utf-8")
        (folder / "following.json").write_text("[]", encoding="utf-8")
    else:
        (folder / "followers_1.html").write_text("<html></html>", encoding="utf-8")
        (folder / "following.html").write_text("<html></html>", encoding="utf-8")
    return folder


def test_finds_html_export(tmp_path: Path) -> None:
    make_export(tmp_path / "instagram-export")
    found = find_exports([tmp_path])
    assert len(found) == 1
    assert found[0].folder.name == "instagram-export"
    assert found[0].following.name == "following.html"
    assert len(found[0].followers) == 1


def test_finds_json_export(tmp_path: Path) -> None:
    make_export(tmp_path / "export", json_format=True)
    found = find_exports([tmp_path])
    assert len(found) == 1
    assert found[0].followers[0].suffix == ".json"


def test_ignores_folders_without_a_pair(tmp_path: Path) -> None:
    lonely = tmp_path / "half"
    lonely.mkdir()
    (lonely / "followers_1.html").write_text("<html></html>", encoding="utf-8")
    assert find_exports([tmp_path]) == []


def test_respects_depth_limit(tmp_path: Path) -> None:
    deep = tmp_path / "a" / "b" / "c" / "d" / "export"
    make_export(deep)
    assert find_exports([tmp_path], max_depth=1) == []
    assert len(find_exports([tmp_path], max_depth=5)) == 1


def test_respects_limit(tmp_path: Path) -> None:
    for index in range(3):
        make_export(tmp_path / f"export{index}")
    assert len(find_exports([tmp_path], limit=2)) == 2


def test_skips_hidden_and_noisy_directories(tmp_path: Path) -> None:
    make_export(tmp_path / ".cache" / "export")
    make_export(tmp_path / "node_modules" / "export")
    assert find_exports([tmp_path]) == []


def test_missing_root_is_ignored(tmp_path: Path) -> None:
    assert find_exports([tmp_path / "nope"]) == []


def test_export_candidate_label(tmp_path: Path) -> None:
    folder = make_export(tmp_path / "my-export")
    candidate = find_exports([tmp_path])[0]
    assert candidate.folder == folder
    assert candidate.label == "my-export"
    assert isinstance(candidate, ExportCandidate)


def test_default_roots_are_existing_directories(tmp_path: Path) -> None:
    roots = default_roots(home=tmp_path, cwd=tmp_path)
    assert roots == [] or all(root.is_dir() for root in roots)


def make_zip_export(archive: Path, entries: dict[str, str] | None = None) -> Path:
    archive.parent.mkdir(parents=True, exist_ok=True)
    files = entries or {
        "followers_and_following/followers_1.html": "<html></html>",
        "followers_and_following/following.html": "<html></html>",
    }
    with zipfile.ZipFile(archive, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return archive


def test_finds_zip_export(tmp_path: Path) -> None:
    archive = make_zip_export(tmp_path / "instagram-export.zip")
    found = find_exports([tmp_path])
    assert len(found) == 1
    assert found[0].folder == archive
    assert found[0].followers == (archive,)
    assert found[0].following == archive
    assert found[0].label == "instagram-export.zip"


def test_ignores_zip_without_a_pair_or_corrupt_or_hidden(tmp_path: Path) -> None:
    make_zip_export(tmp_path / "half.zip", {"followers_1.html": "<html></html>"})
    make_zip_export(tmp_path / "other.zip", {"README.txt": "hi"})
    make_zip_export(tmp_path / ".hidden.zip")
    (tmp_path / "broken.zip").write_bytes(b"not a zip")
    assert find_exports([tmp_path]) == []


def test_ignores_macosx_entries_inside_zip(tmp_path: Path) -> None:
    archive = make_zip_export(
        tmp_path / "export.zip",
        {
            "followers_and_following/followers_1.html": "<html></html>",
            "followers_and_following/following.html": "<html></html>",
            "__MACOSX/followers_and_following/._followers_1.html": "junk",
            "__MACOSX/followers_and_following/._following.html": "junk",
            "followers_and_following/._following.html": "junk",
        },
    )
    found = find_exports([tmp_path])
    assert [candidate.folder for candidate in found] == [archive]


def test_newest_export_comes_first(tmp_path: Path) -> None:
    older = make_export(tmp_path / "older")
    newer = make_zip_export(tmp_path / "newer.zip")
    for path in (older / "following.html", older / "followers_1.html"):
        os.utime(path, (1_000_000, 1_000_000))
    os.utime(newer, (2_000_000, 2_000_000))
    found = find_exports([tmp_path])
    assert [candidate.folder for candidate in found] == [newer, older]
