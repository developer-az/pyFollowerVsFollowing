"""Document metadata reader and stripper for PDF and Office files (stdlib only).

Reads the PDF Info dictionary (and leaves XMP alone for reading) and the
docProps XML parts inside OOXML packages (.docx, .xlsx, .pptx). Stripping writes
a copy: PDF metadata strings and uncompressed XMP streams are blanked in place
with spaces, so byte offsets and the xref table stay valid; OOXML packages get
empty docProps parts written in their place.
"""

from __future__ import annotations

import argparse
import io
import re
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Sequence
from pathlib import Path

from osint_kit.core.errors import InputError, ParseError, UsageError
from osint_kit.core.models import Report, Severity
from osint_kit.core.plugin import BasePlugin, PluginContext

PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"
OOXML_SUFFIXES = frozenset({".docx", ".xlsx", ".pptx"})

_PDF_STRING = rb"\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]+>"
_PDF_FIELD_RE = re.compile(
    rb"/(Title|Author|Subject|Keywords|Creator|Producer|CreationDate|ModDate)\s*("
    + _PDF_STRING
    + rb")"
)

_CORE_FIELDS = {
    "creator": "Creator",
    "lastModifiedBy": "Last modified by",
    "created": "Created",
    "modified": "Modified",
    "title": "Title",
    "subject": "Subject",
    "description": "Description",
    "keywords": "Keywords",
    "category": "Category",
    "revision": "Revision",
}
_APP_FIELDS = {
    "Application": "Application",
    "AppVersion": "App version",
    "Company": "Company",
    "Manager": "Manager",
    "Template": "Template",
}

_EMPTY_CORE = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
    b'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
    b'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>'
)
_EMPTY_APP = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
    b'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>'
)


def detect_document(data: bytes) -> str:
    """Return ``pdf`` or ``ooxml`` from the file's magic bytes."""
    if data.startswith(PDF_MAGIC):
        return "pdf"
    if data.startswith(ZIP_MAGIC):
        return "ooxml"
    raise ParseError("unsupported document format (expected PDF, DOCX, XLSX, or PPTX)")


# ----------------------------------------------------------------------- PDF


def _decode_pdf_string(raw: bytes) -> str:
    if raw.startswith(b"<"):
        digits = re.sub(rb"\s+", b"", raw[1:-1])
        try:
            payload = bytes.fromhex(digits.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            return ""
        if payload.startswith(b"\xfe\xff"):
            return payload[2:].decode("utf-16-be", errors="replace").strip("\x00")
        if payload.startswith(b"\xff\xfe"):
            return payload[2:].decode("utf-16-le", errors="replace").strip("\x00")
        return payload.decode("latin-1", errors="replace").strip("\x00")
    body = raw[1:-1]
    out = bytearray()
    index = 0
    escapes = {
        ord("n"): 10,
        ord("r"): 13,
        ord("t"): 9,
        ord("b"): 8,
        ord("f"): 12,
        ord("("): 40,
        ord(")"): 41,
        ord("\\"): 92,
    }
    while index < len(body):
        byte = body[index]
        if byte == 0x5C and index + 1 < len(body):
            nxt = body[index + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                index += 2
                continue
            if 48 <= nxt <= 55:
                value = 0
                count = 0
                while index + 1 + count < len(body) and count < 3:
                    digit = body[index + 1 + count]
                    if not 48 <= digit <= 55:
                        break
                    value = value * 8 + digit - 48
                    count += 1
                out.append(value & 0xFF)
                index += 1 + count
                continue
            if nxt in (10, 13):
                index += 2
                continue
            out.append(nxt)
            index += 2
            continue
        out.append(byte)
        index += 1
    if out.startswith(b"\xfe\xff"):
        return out[2:].decode("utf-16-be", errors="replace").strip("\x00")
    return out.decode("utf-8", errors="replace").strip()


def _pdf_object_spans(data: bytes, ref_pattern: bytes) -> list[tuple[int, int]]:
    """Byte spans of the objects named by PDF indirect references like /Info 4 0 R."""
    spans: list[tuple[int, int]] = []
    for match in re.finditer(rb"/(" + ref_pattern + rb")\s+(\d+)\s+(\d+)\s+R", data):
        number = re.escape(match.group(2))
        generation = re.escape(match.group(3))
        header = re.search(rb"(?<!\d)" + number + rb"\s+" + generation + rb"\s+obj\b", data)
        if header is None:
            continue
        end = data.find(b"endobj", header.end())
        spans.append((header.end(), len(data) if end == -1 else end))
    return spans


def _pdf_info_span(data: bytes) -> tuple[int, int] | None:
    spans = _pdf_object_spans(data, rb"Info")
    return spans[-1] if spans else None


def read_pdf_metadata(data: bytes) -> dict[str, str]:
    """Read Title/Author/... strings from the PDF Info dictionary."""
    span = _pdf_info_span(data)
    if span is None:
        return {}
    chunk = data[span[0] : span[1]]
    fields: dict[str, str] = {}
    for match in _PDF_FIELD_RE.finditer(chunk):
        key = match.group(1).decode("ascii")
        value = _decode_pdf_string(match.group(2))
        if value:
            fields[key] = value
    return fields


def _blank_pdf_xmp(data: bytearray) -> None:
    """Replace the payload of an uncompressed XMP metadata stream with spaces."""
    for start, end in _pdf_object_spans(bytes(data), rb"Metadata"):
        obj = bytes(data[start:end])
        stream_start = re.search(rb"stream\r?\n", obj)
        stream_end = obj.find(b"endstream", stream_start.end() if stream_start else 0)
        if stream_start is None or stream_end == -1:
            continue
        payload = obj[stream_start.end() : stream_end]
        if not payload.lstrip().startswith((b"<?xpacket", b"<x:xmpmeta", b"<rdf:RDF")):
            continue  # compressed or unexpected stream: leave it untouched
        begin = start + stream_start.end()
        finish = start + stream_end
        data[begin:finish] = b" " * (finish - begin)


def strip_pdf_metadata(data: bytes) -> bytes:
    """Blank PDF metadata values in place, preserving byte offsets and length."""
    mutable = bytearray(data)
    span = _pdf_info_span(data)
    if span is not None:
        start, end = span
        chunk = data[start:end]
        for match in reversed(list(_PDF_FIELD_RE.finditer(chunk))):
            value_start = start + match.start(2)
            value_end = start + match.end(2)
            raw = match.group(2)
            if raw.startswith(b"<"):
                inner = b"0" * (len(raw) - 2)
                mutable[value_start:value_end] = b"<" + inner + b">"
            else:
                mutable[value_start:value_end] = b"(" + b" " * (len(raw) - 2) + b")"
    _blank_pdf_xmp(mutable)
    return bytes(mutable)


# --------------------------------------------------------------------- OOXML


def _xml_fields(xml: bytes, mapping: dict[str, str]) -> dict[str, str]:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ParseError(f"invalid document metadata XML: {exc}") from exc
    fields: dict[str, str] = {}
    for element in root.iter():
        local = element.tag.rsplit("}", 1)[-1]
        label = mapping.get(local)
        text = (element.text or "").strip()
        if label and text:
            fields[label] = text
    return fields


def _open_ooxml(data: bytes) -> zipfile.ZipFile:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ParseError(f"not a valid Office package: {exc}") from exc
    if "[Content_Types].xml" not in archive.namelist():
        archive.close()
        raise ParseError("not a valid Office package (missing [Content_Types].xml)")
    return archive


def read_ooxml_metadata(data: bytes) -> dict[str, str]:
    """Read docProps/core.xml and docProps/app.xml fields from a docx/xlsx/pptx."""
    with _open_ooxml(data) as archive:
        names = set(archive.namelist())
        fields: dict[str, str] = {}
        if "docProps/core.xml" in names:
            fields.update(_xml_fields(archive.read("docProps/core.xml"), _CORE_FIELDS))
        if "docProps/app.xml" in names:
            fields.update(_xml_fields(archive.read("docProps/app.xml"), _APP_FIELDS))
        return fields


def strip_ooxml_metadata(data: bytes) -> bytes:
    """Rewrite an OOXML package with empty docProps parts, keeping content intact."""
    with _open_ooxml(data) as source:
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target:
            for info in source.infolist():
                if info.filename == "docProps/core.xml":
                    target.writestr(info, _EMPTY_CORE)
                elif info.filename == "docProps/app.xml":
                    target.writestr(info, _EMPTY_APP)
                else:
                    target.writestr(info, source.read(info.filename))
    return output.getvalue()


def read_metadata(data: bytes) -> dict[str, str]:
    """Read metadata fields from a PDF or OOXML document."""
    if detect_document(data) == "pdf":
        return read_pdf_metadata(data)
    return read_ooxml_metadata(data)


def strip_metadata(data: bytes) -> bytes:
    """Return a metadata-free copy of a PDF or OOXML document."""
    if detect_document(data) == "pdf":
        return strip_pdf_metadata(data)
    return strip_ooxml_metadata(data)


# --------------------------------------------------------------------- plugin


def _read_document(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError as exc:
        raise InputError(f"document not found: {path}") from exc
    except OSError as exc:
        raise InputError(f"could not read {path}: {exc}") from exc


class DocMetadataPlugin(BasePlugin):
    """Read or strip metadata in PDF and Office documents."""

    NAME = "doc_metadata"
    SUMMARY = "Read or strip metadata in PDF and Office documents (docx/xlsx/pptx)."
    NETWORK = False

    def configure_parser(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("documents", nargs="+", type=Path, metavar="FILE")
        parser.add_argument(
            "--strip",
            action="store_true",
            help="write metadata-stripped copies instead of reporting metadata",
        )
        parser.add_argument(
            "--dest",
            type=Path,
            metavar="PATH",
            help="destination file (single document) or directory (multiple documents)",
        )

    def run(self, options: argparse.Namespace, ctx: PluginContext) -> Report:
        if options.strip:
            return self._strip(options)
        report = Report(
            plugin=self.name,
            target=", ".join(path.name for path in options.documents),
        )
        report.stats["documents"] = len(options.documents)
        report.stats["with_metadata"] = 0
        for path in options.documents:
            data = _read_document(path)
            doc_format = detect_document(data)
            fields = read_metadata(data)
            base = {"file": str(path), "format": doc_format, "bytes": len(data)}
            if not fields:
                report.add(
                    category="no_metadata",
                    subject=path.name,
                    summary="No document metadata found.",
                    details=base,
                )
                continue
            report.stats["with_metadata"] += 1
            report.add(
                category="metadata",
                subject=path.name,
                summary=" · ".join(f"{key}={value}" for key, value in sorted(fields.items())),
                severity=Severity.INFO,
                details={**base, "fields": fields},
                tags=("privacy",),
            )
        return report

    def _strip(self, options: argparse.Namespace) -> Report:
        destinations = _resolve_destinations(options.documents, options.dest)
        report = Report(plugin=self.name, target="strip document metadata")
        report.stats["documents"] = len(options.documents)
        for source, destination in zip(options.documents, destinations, strict=True):
            data = _read_document(source)
            doc_format = detect_document(data)
            before = read_metadata(data)
            cleaned = strip_metadata(data)
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(cleaned)
            except OSError as exc:
                raise InputError(f"could not write {destination}: {exc}") from exc
            report.add(
                category="strip",
                subject=source.name,
                summary=(
                    f"Wrote {destination.name} without metadata ({len(before)} field(s) removed)."
                ),
                details={
                    "source": str(source),
                    "destination": str(destination),
                    "format": doc_format,
                    "removed_fields": sorted(before),
                    "original_bytes": len(data),
                    "cleaned_bytes": len(cleaned),
                },
            )
        return report


def _resolve_destinations(documents: Sequence[Path], dest: Path | None) -> tuple[Path, ...]:
    if dest is None:
        if len(documents) > 1:
            raise UsageError("--dest is required when stripping more than one document")
        return (documents[0].with_name(_clean_name(documents[0])),)
    if len(documents) > 1:
        return tuple(dest / _clean_name(document) for document in documents)
    if dest.suffix:
        return (dest,)
    return (dest / _clean_name(documents[0]),)


def _clean_name(document: Path) -> str:
    return f"{document.stem}.clean{document.suffix}"


__all__ = [
    "DocMetadataPlugin",
    "detect_document",
    "read_metadata",
    "read_ooxml_metadata",
    "read_pdf_metadata",
    "strip_metadata",
    "strip_ooxml_metadata",
    "strip_pdf_metadata",
]
