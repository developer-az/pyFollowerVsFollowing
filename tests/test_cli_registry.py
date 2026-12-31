"""Registry and CLI tests."""

from __future__ import annotations

import json
import zipfile
from io import StringIO
from pathlib import Path
from typing import Any

import pytest

from osint_kit import cli
from osint_kit.core import registry
from osint_kit.core.exports import ExportCandidate
from osint_kit.core.models import Report
from osint_kit.core.plugin import BasePlugin, Plugin, PluginContext
from osint_kit.core.registry import by_name, load_plugins


class ExtraPlugin(BasePlugin):
    NAME = "extra"
    SUMMARY = "An extra plugin registered by a fake entry point."
    NETWORK = False

    def run(self, options: Any, ctx: PluginContext) -> Report:
        return Report(plugin=self.name, target="extra")


class FakeEntryPoint:
    def __init__(self, name: str, value: str, loaded: object) -> None:
        self.name = name
        self.value = value
        self._loaded = loaded

    def load(self) -> object:
        if isinstance(self._loaded, Exception):
            raise self._loaded
        return self._loaded


def builtin_plugins() -> dict[str, Plugin]:
    return load_plugins(include_entry_points=False)


def test_builtin_registry_has_ten_plugins() -> None:
    plugins = builtin_plugins()
    assert set(plugins) == {
        "social_diff",
        "domain_recon",
        "rdap",
        "email_headers",
        "exif",
        "doc_metadata",
        "log_analyzer",
        "hashing",
        "username_check",
        "url_recon",
    }
    assert all(isinstance(plugin, Plugin) for plugin in plugins.values())
    assert by_name(plugins)["social_diff"].network is False


def test_entry_points_extend_and_warn(monkeypatch: pytest.MonkeyPatch) -> None:
    warnings: list[str] = []

    def fake_entry_points(*, group: str) -> list[FakeEntryPoint]:
        assert group == "osint_kit.plugins"
        return [
            FakeEntryPoint("extra", "thirdparty.extra:ExtraPlugin", ExtraPlugin),
            FakeEntryPoint("hashing", "thirdparty.hashing:Nope", ExtraPlugin),
            FakeEntryPoint(
                "email_headers", "osint_kit.plugins.email_headers:EmailHeadersPlugin", ExtraPlugin
            ),
            FakeEntryPoint("broken", "thirdparty.broken:Nope", RuntimeError("kaboom")),
            FakeEntryPoint("not-a-plugin", "thirdparty.bad:Nope", object),
        ]

    monkeypatch.setattr(registry, "entry_points", fake_entry_points)
    plugins = registry.load_plugins(warn=warnings.append)
    assert "extra" in plugins
    assert "broken" not in plugins
    assert "not-a-plugin" not in plugins
    assert any("thirdparty.hashing" in message or "hashing" in message for message in warnings)
    assert any("could not load" in message for message in warnings)
    assert any("protocol" in message for message in warnings)
    assert not any("email_headers" in message for message in warnings)


def test_list_report_and_parser() -> None:
    plugins = builtin_plugins()
    report = cli.list_report(plugins)
    assert report.stats == {"plugins": 10, "network": 4, "local": 6}
    parser = cli.build_parser(plugins)
    help_text = parser.format_help()
    assert "social_diff" in help_text
    assert "url_recon" in help_text
    assert "doc_metadata" in help_text
    assert "list" in help_text


def test_cli_list_json() -> None:
    stdout = StringIO()
    code = cli.main(["list", "--format", "json"], plugins=builtin_plugins(), stdout=stdout)
    assert code == 0
    payload = json.loads(stdout.getvalue())
    assert payload["plugin"] == "list"
    assert payload["stats"]["plugins"] == 10


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["--version"], plugins=builtin_plugins())
    assert code == 0
    assert "osint-kit 0.1.0" in capsys.readouterr().out


def test_cli_argparse_error_returns_two(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["social_diff"], plugins=builtin_plugins())
    assert code == 2
    assert "required" in capsys.readouterr().err


def test_cli_social_diff_end_to_end(fixtures: Path) -> None:
    stdout = StringIO()
    code = cli.main(
        [
            "social_diff",
            "--followers",
            str(fixtures / "instagram_html"),
            "--following",
            str(fixtures / "instagram_html"),
            "--format",
            "json",
        ],
        plugins=builtin_plugins(),
        stdout=stdout,
    )
    assert code == 0
    payload = json.loads(stdout.getvalue())
    categories = {finding["category"] for finding in payload["findings"]}
    assert {"non_follower", "fan"} <= categories
    assert payload["stats"]["followers"] == 4
    assert "not_instagram" not in json.dumps(payload)


def test_cli_html_output(fixtures: Path) -> None:
    stdout = StringIO()
    code = cli.main(
        [
            "social_diff",
            "--followers",
            str(fixtures / "instagram_html"),
            "--following",
            str(fixtures / "instagram_html"),
            "--format",
            "html",
        ],
        plugins=builtin_plugins(),
        stdout=stdout,
    )
    assert code == 0
    assert stdout.getvalue().startswith("<!doctype html>")
    assert "osint-kit report: social_diff" in stdout.getvalue()


def test_cli_writes_output_file(fixtures: Path, tmp_path: Path) -> None:
    destination = tmp_path / "out" / "report.md"
    code = cli.main(
        [
            "social_diff",
            "--followers",
            str(fixtures / "instagram_html" / "followers_1.html"),
            "--following",
            str(fixtures / "instagram_html" / "following.html"),
            "--format",
            "md",
            "--output",
            str(destination),
        ],
        plugins=builtin_plugins(),
    )
    assert code == 0
    assert destination.read_text(encoding="utf-8").startswith("# osint-kit report")


def test_cli_errors_are_nonzero(fixtures: Path) -> None:
    stderr = StringIO()
    code = cli.main(
        [
            "social_diff",
            "--followers",
            str(fixtures / "missing.html"),
            "--following",
            str(fixtures / "instagram_html" / "following.html"),
        ],
        plugins=builtin_plugins(),
        stderr=stderr,
    )
    assert code == 2
    assert "does not exist" in stderr.getvalue()

    stderr = StringIO()
    code = cli.main(
        ["domain_recon", "example.com", "--offline"],
        plugins=builtin_plugins(),
        stderr=stderr,
    )
    assert code == 2
    assert "needs the network" in stderr.getvalue()

    stderr = StringIO()
    code = cli.main(
        ["hashing", "--text", "x", "--retries", "-1"],
        plugins=builtin_plugins(),
        stderr=stderr,
    )
    assert code == 2
    assert "retries" in stderr.getvalue()


def test_cli_unknown_plugin_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    stderr = StringIO()
    code = cli.main(["nope"], plugins=builtin_plugins(), stderr=stderr)
    assert code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_network_notice_printed_once() -> None:
    stderr = StringIO()
    context = PluginContext(stderr=stderr, use_cache=False)
    context.announce_network()
    context.announce_network()
    assert stderr.getvalue().count("read-only requests") == 1
    context.close()


def export_zip(tmp_path: Path, fixtures: Path) -> Path:
    followers = (fixtures / "instagram_html" / "followers_1.html").read_text(encoding="utf-8")
    following = (fixtures / "instagram_html" / "following.html").read_text(encoding="utf-8")
    archive = tmp_path / "instagram-export.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("followers_and_following/followers_1.html", followers)
        zf.writestr("followers_and_following/following.html", following)
    return archive


def test_cli_me_reads_a_zip_directly(fixtures: Path, tmp_path: Path) -> None:
    archive = export_zip(tmp_path, fixtures)
    stdout = StringIO()
    code = cli.main(
        ["me", "--path", str(archive), "--only", "non_followers", "--format", "json"],
        plugins=builtin_plugins(),
        stdout=stdout,
    )
    assert code == 0
    payload = json.loads(stdout.getvalue())
    assert payload["plugin"] == "social_diff"
    assert {finding["category"] for finding in payload["findings"]} == {"non_follower"}
    assert {f["subject"] for f in payload["findings"]} == {"dave", "frank"}
    assert payload["stats"]["followers"] == 3


def test_cli_me_uses_newest_export_and_older_as_previous(
    fixtures: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    html = fixtures / "instagram_html"
    newest = ExportCandidate(
        folder=html,
        followers=(html / "followers_1.html", html / "followers_2.html"),
        following=html / "following.html",
    )
    older = ExportCandidate(
        folder=html / "previous",
        followers=(html / "previous" / "followers_1.html",),
        following=html / "previous" / "followers_1.html",
    )
    monkeypatch.setattr(cli, "find_exports", lambda: [newest, older])
    stdout = StringIO()
    code = cli.main(["me", "--format", "json"], plugins=builtin_plugins(), stdout=stdout)
    assert code == 0
    payload = json.loads(stdout.getvalue())
    categories = {finding["category"] for finding in payload["findings"]}
    assert {"non_follower", "fan", "new_follower", "lost_follower"} <= categories
    assert payload["stats"]["followers"] == 4
    assert payload["metadata"]["previous_sources"]


def test_cli_me_table_output(fixtures: Path, tmp_path: Path) -> None:
    archive = export_zip(tmp_path, fixtures)
    stdout = StringIO()
    code = cli.main(["me", "--path", str(archive)], plugins=builtin_plugins(), stdout=stdout)
    assert code == 0
    rendered = stdout.getvalue()
    assert "you follow: 4 · follow you: 3 · mutual: 2" in rendered
    assert "You follow them, they don't follow you back (2)" in rendered
    assert "They follow you, you don't follow back (1)" in rendered


def test_cli_me_without_an_export_explains_the_steps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "find_exports", lambda: [])
    stderr = StringIO()
    code = cli.main(["me"], plugins=builtin_plugins(), stderr=stderr)
    assert code == 2
    message = stderr.getvalue()
    assert "No Instagram export found" in message
    assert "Accounts Center" in message
    assert "osint-kit me --path PATH" in message
    assert "TUTORIAL.md" in message


def test_cli_me_missing_path_is_an_error() -> None:
    stderr = StringIO()
    code = cli.main(
        ["me", "--path", "no-such-export.zip"],
        plugins=builtin_plugins(),
        stderr=stderr,
    )
    assert code == 2
    assert "does not exist" in stderr.getvalue()
