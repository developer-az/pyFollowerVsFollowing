"""Audit one URL: redirect chain, security headers, and TLS certificate expiry.

Read-only GETs against the host the user named. Redirects are followed one hop
at a time so each Location is recorded and rate-limited like any other request.
"""

from __future__ import annotations

import argparse
import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urljoin, urlsplit

from osint_kit.core.errors import UsageError
from osint_kit.core.http import HttpResponse
from osint_kit.core.models import Report, Severity
from osint_kit.core.plugin import BasePlugin, PluginContext

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("strict-transport-security", "HSTS forces HTTPS on repeat visits"),
    ("content-security-policy", "CSP limits what injected scripts can do"),
    ("x-content-type-options", "stops MIME type sniffing"),
    ("x-frame-options", "blocks framing; a CSP frame-ancestors directive also counts"),
    ("referrer-policy", "limits referrer leakage"),
    ("permissions-policy", "restricts browser features"),
)


@dataclass(frozen=True)
class TlsCertificate:
    """The subset of a peer certificate we report."""

    not_after: datetime
    issuer: str
    subject: str


def parse_target(raw: str) -> str:
    """Validate a user-supplied URL, adding ``https://`` when the scheme is missing."""
    target = raw.strip()
    if not target:
        raise UsageError("URL is required")
    if "://" not in target:
        target = f"https://{target}"
    parts = urlsplit(target)
    if parts.scheme not in {"http", "https"}:
        raise UsageError(f"only http:// and https:// URLs are supported, got {parts.scheme!r}")
    if not parts.hostname:
        raise UsageError(f"could not find a host in {raw!r}")
    if parts.username is not None or parts.password is not None:
        raise UsageError("URLs with embedded credentials are refused")
    return target


def _common_name(entries: object) -> str:
    if isinstance(entries, tuple):
        for rdn in entries:
            for pair in rdn:
                if isinstance(pair, tuple) and len(pair) == 2 and pair[0] == "commonName":
                    return str(pair[1])
    return ""


def _tls_context() -> ssl.SSLContext:
    """System trust store plus certifi's bundle, which is fresher on some Pythons."""
    context = ssl.create_default_context()
    try:
        import certifi
    except ImportError:  # pragma: no cover - httpx depends on certifi in practice
        return context
    try:
        context.load_verify_locations(cafile=certifi.where())
    except (OSError, ssl.SSLError):  # pragma: no cover - unreadable bundle keeps system CAs
        return context
    return context


def fetch_tls_certificate(host: str, port: int = 443, *, timeout: float = 15.0) -> TlsCertificate:
    """Open a TLS connection and read the peer certificate's expiry and names."""
    context = _tls_context()
    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=host) as tls,
    ):
        cert = tls.getpeercert()
    if not cert:
        raise ssl.SSLError("server returned no certificate")
    not_after_raw = cert.get("notAfter")
    if not isinstance(not_after_raw, str):
        raise ssl.SSLError("certificate has no expiry date")
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after_raw), tz=UTC)
    return TlsCertificate(
        not_after=not_after,
        issuer=_common_name(cert.get("issuer")),
        subject=_common_name(cert.get("subject")),
    )


class UrlReconPlugin(BasePlugin):
    """Follow redirects, check security headers, and read TLS expiry for one URL."""

    NAME = "url_recon"
    SUMMARY = "Follow a URL's redirects and check security headers and TLS expiry."
    NETWORK = True

    def configure_parser(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("url", metavar="URL", help="the http(s) URL or bare domain to check")
        parser.add_argument(
            "--max-hops",
            type=int,
            default=10,
            metavar="N",
            help="stop after N redirects (default 10)",
        )
        parser.add_argument(
            "--no-tls",
            action="store_true",
            help="skip the TLS certificate check",
        )

    def run(self, options: argparse.Namespace, ctx: PluginContext) -> Report:
        start = parse_target(options.url)
        if options.max_hops < 0:
            raise UsageError("--max-hops cannot be negative")
        client = ctx.http()
        report = Report(plugin=self.name, target=start)
        current = start
        visited = {current}
        hops = 0
        final: HttpResponse | None = None
        while True:
            response = client.get(current, follow_redirects=False, use_cache=False)
            location = response.headers.get("location")
            if response.status_code in REDIRECT_STATUSES and location:
                target = urljoin(current, location)
                scheme = urlsplit(target).scheme
                if scheme not in {"http", "https"}:
                    report.add(
                        category="redirect",
                        subject=current,
                        summary=f"HTTP {response.status_code} redirects to unsupported scheme: {target}",
                        severity=Severity.MEDIUM,
                        details={"status": response.status_code, "location": target},
                    )
                    break
                report.add(
                    category="redirect",
                    subject=current,
                    summary=f"HTTP {response.status_code} -> {target}",
                    details={"status": response.status_code, "location": target},
                )
                hops += 1
                if target in visited:
                    report.add(
                        category="redirect_loop",
                        subject=target,
                        summary="Redirect loop detected.",
                        severity=Severity.MEDIUM,
                        details={"hops": hops},
                    )
                    break
                if hops > options.max_hops:
                    report.add(
                        category="redirect_limit",
                        subject=target,
                        summary=f"Stopped after {options.max_hops} redirect(s).",
                        severity=Severity.LOW,
                        details={"hops": hops},
                    )
                    break
                visited.add(target)
                current = target
                continue
            final = response
            break

        report.stats["redirects"] = hops
        if final is not None:
            self._report_final(report, final, hops)
            parts = urlsplit(final.url)
            if parts.scheme == "https" and not options.no_tls:
                self._report_tls(report, parts.hostname or "", parts.port or 443, ctx.timeout)
        return report

    def _report_final(self, report: Report, response: HttpResponse, hops: int) -> None:
        plural = "s" if hops != 1 else ""
        report.add(
            category="final",
            subject=response.url,
            summary=f"HTTP {response.status_code} after {hops} redirect{plural}",
            details={"url": response.url, "status": response.status_code, "redirects": hops},
        )
        report.stats["status"] = response.status_code
        scheme = urlsplit(response.url).scheme
        if scheme == "http":
            report.add(
                category="transport",
                subject=response.url,
                summary="Final page is served over plain HTTP, not HTTPS.",
                severity=Severity.MEDIUM,
                details={"scheme": "http"},
            )
        csp = response.headers.get("content-security-policy", "")
        missing = 0
        for header, why in SECURITY_HEADERS:
            if header == "strict-transport-security" and scheme == "http":
                continue
            value = response.headers.get(header)
            if header == "x-frame-options" and not value and "frame-ancestors" in csp:
                value = "covered by CSP frame-ancestors"
            if value:
                report.add(
                    category="header",
                    subject=header,
                    summary=f"Present: {value}",
                    details={"header": header, "present": True, "value": value, "why": why},
                )
            else:
                missing += 1
                report.add(
                    category="header",
                    subject=header,
                    summary=f"Missing: {why}.",
                    severity=Severity.LOW,
                    details={"header": header, "present": False, "why": why},
                )
        report.stats["missing_headers"] = missing

    def _report_tls(self, report: Report, host: str, port: int, timeout: float) -> None:
        subject = f"{host}:{port}"
        try:
            certificate = fetch_tls_certificate(host, port, timeout=timeout)
        except (OSError, ssl.SSLError) as exc:
            report.add(
                category="tls",
                subject=subject,
                summary=f"Could not read the TLS certificate: {exc}",
                severity=Severity.LOW,
                details={"error": str(exc)},
            )
            return
        days_left = (certificate.not_after - datetime.now(UTC)).days
        report.stats["tls_days_left"] = days_left
        severity = Severity.INFO
        if days_left < 7:
            severity = Severity.HIGH
        elif days_left < 30:
            severity = Severity.MEDIUM
        report.add(
            category="tls",
            subject=subject,
            summary=(
                f"TLS certificate expires in {days_left} days "
                f"({certificate.not_after.date().isoformat()})."
            ),
            severity=severity,
            details={
                "not_after": certificate.not_after.isoformat(),
                "days_left": days_left,
                "issuer": certificate.issuer,
                "subject": certificate.subject,
            },
        )


__all__ = [
    "REDIRECT_STATUSES",
    "SECURITY_HEADERS",
    "TlsCertificate",
    "UrlReconPlugin",
    "fetch_tls_certificate",
    "parse_target",
]
