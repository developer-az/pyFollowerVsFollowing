"""url_recon: redirect chain, security headers, and TLS expiry."""

from __future__ import annotations

import argparse
import ssl
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from osint_kit.core.errors import UsageError
from osint_kit.core.models import Severity
from osint_kit.plugins import url_recon
from osint_kit.plugins.url_recon import TlsCertificate, UrlReconPlugin, parse_target


def options(url: str, *, max_hops: int = 10, no_tls: bool = True) -> argparse.Namespace:
    return argparse.Namespace(url=url, max_hops=max_hops, no_tls=no_tls)


def test_parse_target() -> None:
    assert parse_target("example.com") == "https://example.com"
    assert parse_target("http://example.com/a") == "http://example.com/a"
    with pytest.raises(UsageError, match="http"):
        parse_target("ftp://example.com")
    with pytest.raises(UsageError, match="host"):
        parse_target("https://")
    with pytest.raises(UsageError, match="credentials"):
        parse_target("https://user:pass@example.com")
    with pytest.raises(UsageError, match="required"):
        parse_target("  ")


def test_redirect_chain_and_headers(context_factory: Any) -> None:
    final_headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if (
            request.url.scheme == "http"
            and request.url.host == "example.com"
            and url
            in {
                "http://example.com",
                "http://example.com/",
            }
        ):
            return httpx.Response(301, headers={"Location": "/next"})
        if url == "http://example.com/next":
            return httpx.Response(302, headers={"Location": "https://example.com/final"})
        if url == "https://example.com/final":
            return httpx.Response(200, text="ok", headers=final_headers)
        return httpx.Response(404)

    report = UrlReconPlugin().run(options("http://example.com"), context_factory(handler))
    assert report.stats["redirects"] == 2
    assert report.stats["status"] == 200
    assert report.stats["missing_headers"] == 0
    redirects = [f for f in report.findings if f.category == "redirect"]
    assert [f.details["location"] for f in redirects] == [
        "http://example.com/next",
        "https://example.com/final",
    ]
    final = next(f for f in report.findings if f.category == "final")
    assert final.subject == "https://example.com/final"
    assert final.summary == "HTTP 200 after 2 redirects"
    headers = {f.subject: f for f in report.findings if f.category == "header"}
    assert headers["x-frame-options"].details["present"] is True
    assert "frame-ancestors" in headers["x-frame-options"].details["value"]
    assert headers["strict-transport-security"].details["present"] is True


def test_missing_headers_and_plain_http(context_factory: Any) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="hello")

    report = UrlReconPlugin().run(options("http://example.com"), context_factory(handler))
    assert report.stats["missing_headers"] == 5
    transport = next(f for f in report.findings if f.category == "transport")
    assert transport.severity == Severity.MEDIUM
    subjects = {f.subject for f in report.findings if f.category == "header"}
    assert "strict-transport-security" not in subjects
    missing = [f for f in report.findings if f.category == "header"]
    assert all(f.severity == Severity.LOW for f in missing)


def test_tls_expiry_findings(context_factory: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ok", headers={"Strict-Transport-Security": "max-age=1"})

    soon = datetime.now(UTC) + timedelta(days=10, hours=1)

    def valid_cert(host: str, _port: int, *, timeout: float) -> TlsCertificate:
        return TlsCertificate(soon, "Test CA", f"{host}:{timeout}")

    monkeypatch.setattr(url_recon, "fetch_tls_certificate", valid_cert)
    report = UrlReconPlugin().run(
        options("https://example.com", no_tls=False), context_factory(handler)
    )
    assert report.stats["tls_days_left"] == 10
    tls = next(f for f in report.findings if f.category == "tls")
    assert tls.severity == Severity.MEDIUM
    assert "expires in 10 days" in tls.summary
    assert tls.details["issuer"] == "Test CA"

    def broken(_host: str, _port: int, *, timeout: float) -> TlsCertificate:
        raise ssl.SSLError(f"handshake failed after {timeout}s")

    monkeypatch.setattr(url_recon, "fetch_tls_certificate", broken)
    failed = UrlReconPlugin().run(
        options("https://example.com", no_tls=False), context_factory(handler)
    )
    tls_failure = next(f for f in failed.findings if f.category == "tls")
    assert tls_failure.severity == Severity.LOW
    assert "Could not read the TLS certificate" in tls_failure.summary


def test_redirect_loop_and_hop_limit(context_factory: Any) -> None:
    def loop_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/a":
            return httpx.Response(302, headers={"Location": "/b"})
        return httpx.Response(302, headers={"Location": "/a"})

    report = UrlReconPlugin().run(options("https://example.com/a"), context_factory(loop_handler))
    assert any(f.category == "redirect_loop" for f in report.findings)
    assert not any(f.category == "final" for f in report.findings)

    def chain_handler(request: httpx.Request) -> httpx.Response:
        step = int(request.url.path.strip("/") or "0")
        return httpx.Response(302, headers={"Location": f"/{step + 1}"})

    limited = UrlReconPlugin().run(
        options("https://example.com/0", max_hops=2), context_factory(chain_handler)
    )
    assert any(f.category == "redirect_limit" for f in limited.findings)
    assert limited.stats["redirects"] == 3


def test_unsupported_redirect_scheme(context_factory: Any) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "ftp://example.com/file"})

    report = UrlReconPlugin().run(options("https://example.com"), context_factory(handler))
    finding = next(f for f in report.findings if f.category == "redirect")
    assert finding.severity == Severity.MEDIUM
    assert "unsupported scheme" in finding.summary
    assert not any(f.category == "final" for f in report.findings)


def test_tls_context_loads_trusted_roots() -> None:
    context = url_recon._tls_context()
    assert context.cert_store_stats()["x509_ca"] > 0


def test_negative_max_hops_rejected(context_factory: Any) -> None:
    with pytest.raises(UsageError, match="max-hops"):
        UrlReconPlugin().run(options("https://example.com", max_hops=-1), context_factory())
