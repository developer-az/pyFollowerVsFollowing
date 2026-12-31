"""doc_metadata: PDF and Office metadata reading and stripping."""

from __future__ import annotations

import argparse
import io
import zipfile
from pathlib import Path
from typing import Any

import pytest

from osint_kit.core.errors import InputError, ParseError, UsageError
from osint_kit.plugins.doc_metadata import (
    DocMetadataPlugin,
    detect_document,
    read_metadata,
    read_ooxml_metadata,
    read_pdf_metadata,
    strip_metadata,
    strip_ooxml_metadata,
    strip_pdf_metadata,
)


def build_pdf() -> bytes:
    info = (
        b"<< /Title (Quarterly Plan \\(Q1\\)) "
        b"/Author <FEFF004A0061006E006500200044006F0065> "
        b"/CreationDate (D:20240102030405Z) /Producer (TestWriter) >>"
    )
    xmp = (
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description>'
        b"<dc:creator>Secret XMP Author</dc:creator>"
        b"</rdf:Description></rdf:RDF></x:xmpmeta>"
    )
    parts = [
        b"%PDF-1.4\n",
        b"1 0 obj\n<< /Type /Catalog >>\nendobj\n",
        b"4 0 obj\n" + info + b"\nendobj\n",
        b"5 0 obj\n<< /Type /Metadata /Subtype /XML /Length "
        + str(len(xmp)).encode()
        + b" >>\nstream\n"
        + xmp
        + b"\nendstream\nendobj\n",
        b"trailer\n<< /Size 6 /Root 1 0 R /Info 4 0 R /Metadata 5 0 R >>\nstartxref\n0\n%%EOF\n",
    ]
    return b"".join(parts)


def build_ooxml() -> bytes:
    core = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        b'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
        b'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        b"<dc:title>Quarterly Plan</dc:title><dc:creator>Jane Doe</dc:creator>"
        b"<cp:lastModifiedBy>Jane</cp:lastModifiedBy>"
        b'<dcterms:created xsi:type="dcterms:W3CDTF">2024-01-02T03:04:05Z</dcterms:created>'
        b"</cp:coreProperties>"
    )
    app = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
        b"<Application>TestWord</Application><Company>Acme Corp</Company></Properties>"
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("docProps/core.xml", core)
        archive.writestr("docProps/app.xml", app)
        archive.writestr(
            "word/document.xml",
            '<w:document xmlns:w="x"><w:body>Hello</w:body></w:document>',
        )
    return buffer.getvalue()


def test_detect_document_and_unsupported() -> None:
    assert detect_document(build_pdf()) == "pdf"
    assert detect_document(build_ooxml()) == "ooxml"
    with pytest.raises(ParseError, match="unsupported"):
        detect_document(b"hello")


def test_read_pdf_metadata() -> None:
    fields = read_pdf_metadata(build_pdf())
    assert fields == {
        "Title": "Quarterly Plan (Q1)",
        "Author": "Jane Doe",
        "CreationDate": "D:20240102030405Z",
        "Producer": "TestWriter",
    }
    assert read_pdf_metadata(b"%PDF-1.4\n%%EOF\n") == {}


def test_strip_pdf_metadata_preserves_size_and_layout() -> None:
    data = build_pdf()
    cleaned = strip_pdf_metadata(data)
    assert len(cleaned) == len(data)
    assert cleaned.startswith(b"%PDF-")
    for secret in (
        b"Quarterly Plan",
        b"TestWriter",
        b"D:2024",
        b"Secret XMP Author",
        b"004A0061006E0065",
    ):
        assert secret not in cleaned
    assert read_pdf_metadata(cleaned) == {}
    assert b"/Info 4 0 R" in cleaned


def test_read_ooxml_metadata() -> None:
    fields = read_ooxml_metadata(build_ooxml())
    assert fields == {
        "Title": "Quarterly Plan",
        "Creator": "Jane Doe",
        "Last modified by": "Jane",
        "Created": "2024-01-02T03:04:05Z",
        "Application": "TestWord",
        "Company": "Acme Corp",
    }


def test_strip_ooxml_metadata_keeps_content() -> None:
    cleaned = strip_ooxml_metadata(build_ooxml())
    assert strip_metadata(build_ooxml()) == cleaned
    assert read_metadata(cleaned) == {}
    with zipfile.ZipFile(io.BytesIO(cleaned)) as archive:
        assert b"Hello" in archive.read("word/document.xml")
        assert b"Jane" not in archive.read("docProps/core.xml")
        assert b"Acme" not in archive.read("docProps/app.xml")


def test_bad_ooxml_errors() -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("foo.txt", "hi")
    with pytest.raises(ParseError, match="Office package"):
        read_ooxml_metadata(buffer.getvalue())
    with pytest.raises(ParseError, match="Office package"):
        read_ooxml_metadata(b"PK\x03\x04broken")


def test_plugin_analyze(context_factory: Any, tmp_path: Path) -> None:
    pdf_path = tmp_path / "report.pdf"
    pdf_path.write_bytes(build_pdf())
    docx_path = tmp_path / "plan.docx"
    docx_path.write_bytes(build_ooxml())
    clean = tmp_path / "clean.pdf"
    clean.write_bytes(b"%PDF-1.4\n%%EOF\n")
    report = DocMetadataPlugin().run(
        argparse.Namespace(documents=[pdf_path, docx_path, clean], strip=False, dest=None),
        context_factory(),
    )
    assert report.stats == {"documents": 3, "with_metadata": 2}
    metadata = [f for f in report.findings if f.category == "metadata"]
    assert len(metadata) == 2
    pdf_finding = next(f for f in metadata if f.subject == "report.pdf")
    assert pdf_finding.details["fields"]["Author"] == "Jane Doe"
    assert pdf_finding.details["format"] == "pdf"
    assert any(f.category == "no_metadata" for f in report.findings)


def test_plugin_strip_destinations(context_factory: Any, tmp_path: Path) -> None:
    pdf_path = tmp_path / "report.pdf"
    pdf_path.write_bytes(build_pdf())
    docx_path = tmp_path / "plan.docx"
    docx_path.write_bytes(build_ooxml())
    ctx = context_factory()

    report = DocMetadataPlugin().run(
        argparse.Namespace(documents=[pdf_path], strip=True, dest=None), ctx
    )
    cleaned_pdf = tmp_path / "report.clean.pdf"
    assert cleaned_pdf.exists()
    assert read_metadata(cleaned_pdf.read_bytes()) == {}
    finding = report.findings[0]
    assert finding.category == "strip"
    assert finding.details["destination"] == str(cleaned_pdf)
    assert finding.details["removed_fields"] == [
        "Author",
        "CreationDate",
        "Producer",
        "Title",
    ]

    destination = tmp_path / "out" / "safe.pdf"
    DocMetadataPlugin().run(
        argparse.Namespace(documents=[pdf_path], strip=True, dest=destination), ctx
    )
    assert destination.exists()

    directory = tmp_path / "many"
    DocMetadataPlugin().run(
        argparse.Namespace(documents=[pdf_path, docx_path], strip=True, dest=directory), ctx
    )
    assert (directory / "report.clean.pdf").exists()
    assert (directory / "plan.clean.docx").exists()
    assert read_metadata((directory / "plan.clean.docx").read_bytes()) == {}


def test_plugin_strip_requires_dest_for_multiple(context_factory: Any, tmp_path: Path) -> None:
    first = tmp_path / "a.pdf"
    first.write_bytes(b"%PDF-1.4\n%%EOF\n")
    second = tmp_path / "b.pdf"
    second.write_bytes(b"%PDF-1.4\n%%EOF\n")
    with pytest.raises(UsageError, match="--dest"):
        DocMetadataPlugin().run(
            argparse.Namespace(documents=[first, second], strip=True, dest=None),
            context_factory(),
        )


def test_plugin_missing_document(context_factory: Any, tmp_path: Path) -> None:
    with pytest.raises(InputError, match="not found"):
        DocMetadataPlugin().run(
            argparse.Namespace(documents=[tmp_path / "nope.pdf"], strip=False, dest=None),
            context_factory(),
        )
