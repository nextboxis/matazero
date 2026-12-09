"""PowerPoint (PPTX), Word (DOCX), and Excel (XLSX) OpenXML Container Reader.

Parses presentation packages, enumerates all embedded slide images, extracts document
metadata (author, creation/modification dates, revisions, software application),
and discovers hidden slides and speaker notes.
"""

from __future__ import annotations
import io
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path, PureWindowsPath
from typing import Any, Dict, List, Optional, Tuple
from imgint.core.container.base import ContainerReader
from imgint.core.model.record import StructuralUnit, MetadataBlock, Diagnostic
from imgint.core.source.reader import BoundedReader, SourceBoundsError


class OfficeContainerReader(ContainerReader):
    """Parses Office OpenXML packages (.pptx, .docx, .xlsx) for embedded images and metadata."""

    MAX_ZIP_ENTRY_BYTES = 16 * 1024 * 1024
    MAX_XML_ENTRY_BYTES = 2 * 1024 * 1024
    MAX_TOTAL_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
    MAX_COMPRESSION_RATIO = 100.0

    @staticmethod
    def _validate_safe_xml(raw_xml: bytes) -> None:
        if len(raw_xml) > 2 * 1024 * 1024:
            raise ValueError("Office XML payload exceeds 2MB safety cap")
        normalized_upper = raw_xml.replace(b"\x00", b"").upper()
        if any(tok in normalized_upper for tok in (b"<!DOCTYPE", b"<!ENTITY", b"<!ELEMENT", b"<!ATTLIST")):
            raise ValueError("Unsafe XML DTD/Entity declaration rejected (XXE/Billion Laughs protection)")

    def handles(self, format_name: str) -> bool:
        return format_name in ("PPTX", "DOCX", "XLSX", "OFFICE_XML", "ZIP")

    def read(
        self, reader: BoundedReader
    ) -> Tuple[List[StructuralUnit], List[MetadataBlock], List[Diagnostic]]:
        units: List[StructuralUnit] = []
        blocks: List[MetadataBlock] = []
        diagnostics: List[Diagnostic] = []

        zip_source: Any
        if reader.path is not None and reader.path.is_file():
            zip_source = reader.path
            container_size = reader.size
        else:
            raw_data = reader.read_bytes(0, min(reader.size, reader.max_read_size))
            zip_source = io.BytesIO(raw_data)
            container_size = len(raw_data)

        try:
            with zipfile.ZipFile(zip_source, "r") as zf:
                infolist = zf.infolist()

                media_files = []
                notes_files = []
                slides_files = []
                total_uncompressed = 0

                def _safe_zip_read(info: zipfile.ZipInfo, max_bytes: int) -> bytes:
                    nonlocal total_uncompressed
                    reader.check_unit_budget()
                    if "\x00" in info.filename:
                        raise SourceBoundsError(f"NUL byte detected in ZIP entry name: {info.filename!r}")
                    norm_name = info.filename.replace("\\", "/")
                    p_info = Path(info.filename)
                    win_info = PureWindowsPath(info.filename)
                    posix_parts = [part for part in norm_name.split("/") if part]
                    if (
                        ".." in posix_parts
                        or p_info.is_absolute()
                        or bool(p_info.drive)
                        or bool(win_info.drive)
                        or ":" in info.filename
                        or info.filename.startswith(("/", "\\"))
                    ):
                        raise SourceBoundsError(f"Zip Slip path traversal detected in entry: {info.filename}")
                    unix_mode = (info.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        raise SourceBoundsError(f"Symlink entry rejected in ZIP archive: {info.filename}")
                    if info.file_size > max_bytes:
                        raise SourceBoundsError(
                            f"ZIP entry '{info.filename}' uncompressed size ({info.file_size:,} B) exceeds safety limit ({max_bytes:,} B)."
                        )
                    if info.compress_size > 0 and info.file_size > 65536:
                        ratio = info.file_size / max(1, info.compress_size)
                        if ratio > self.MAX_COMPRESSION_RATIO:
                            raise SourceBoundsError(
                                f"Potential ZIP decompression bomb in '{info.filename}' (compression ratio {ratio:.1f}x > {self.MAX_COMPRESSION_RATIO}x)."
                            )
                    remaining_budget = self.MAX_TOTAL_UNCOMPRESSED_BYTES - total_uncompressed
                    if remaining_budget <= 0 or total_uncompressed + info.file_size > self.MAX_TOTAL_UNCOMPRESSED_BYTES:
                        raise SourceBoundsError(
                            f"Cumulative uncompressed Office package size exceeds safety cap ({self.MAX_TOTAL_UNCOMPRESSED_BYTES:,} B)."
                        )
                    read_cap = min(max_bytes, remaining_budget)
                    with zf.open(info, "r") as zf_entry:
                        data = zf_entry.read(read_cap + 1)
                    if len(data) > read_cap:
                        raise SourceBoundsError(
                            f"ZIP entry '{info.filename}' exceeded safety cap ({read_cap:,} B) during stream read."
                        )
                    if len(data) > 65536:
                        actual_ratio = len(data) / max(1, info.compress_size)
                        if actual_ratio > self.MAX_COMPRESSION_RATIO:
                            raise SourceBoundsError(
                                f"Potential ZIP decompression bomb in '{info.filename}' (actual ratio {actual_ratio:.1f}x > {self.MAX_COMPRESSION_RATIO}x)."
                            )
                    total_uncompressed += len(data)
                    return data

                _EMBEDDED_IMG_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff"}
                for info in infolist:
                    fname = info.filename
                    if info.is_dir():
                        continue
                    ext_low = Path(fname).suffix.lower()
                    is_office_media = fname.startswith(("ppt/media/", "word/media/", "xl/media/", "Pictures/")) and len(media_files) < 64
                    is_zip_image = ext_low in _EMBEDDED_IMG_EXTS and len(media_files) < 64
                    if is_office_media or is_zip_image:
                        try:
                            img_bytes = _safe_zip_read(info, self.MAX_ZIP_ENTRY_BYTES)
                        except SourceBoundsError as se:
                            diagnostics.append(
                                Diagnostic(level="warning", message=str(se), source="office_reader", offset=info.header_offset)
                            )
                            continue
                        media_files.append(info)
                        safe_media_name = Path(fname).name
                        units.append(
                            StructuralUnit(
                                name=f"EMBEDDED_IMAGE:{safe_media_name}",
                                offset=info.header_offset,
                                length=len(img_bytes),
                                data_offset=info.header_offset,
                                data_length=info.compress_size,
                                description=f"Embedded presentation image ({safe_media_name}, {len(img_bytes):,} bytes)",
                                payload=img_bytes[:4096],
                            )
                        )
                        blocks.append(
                            MetadataBlock(
                                kind="EMBEDDED_IMAGE",
                                offset=info.header_offset,
                                length=len(img_bytes),
                                raw_bytes=img_bytes,
                                source_unit=safe_media_name,
                            )
                        )
                    elif fname.startswith("ppt/notesSlides/"):
                        notes_files.append(info)
                    elif fname.startswith("ppt/slides/"):
                        slides_files.append(info)

                if media_files:
                    units.append(
                        StructuralUnit(
                            name="OFFICE_MEDIA_COLLECTION",
                            offset=0,
                            length=container_size,
                            data_offset=0,
                            data_length=sum(m.file_size for m in media_files),
                            description=f"Collection of {len(media_files)} embedded image/media assets inside presentation",
                        )
                    )

                if "docProps/core.xml" in zf.namelist():
                    core_bytes = _safe_zip_read(zf.getinfo("docProps/core.xml"), self.MAX_XML_ENTRY_BYTES)
                    blocks.append(
                        MetadataBlock(
                            kind="OFFICE_CORE_PROPERTIES",
                            offset=0,
                            length=len(core_bytes),
                            raw_bytes=core_bytes,
                            source_unit="docProps/core.xml",
                        )
                    )
                    self._parse_core_properties(core_bytes, units)

                if "docProps/app.xml" in zf.namelist():
                    app_bytes = _safe_zip_read(zf.getinfo("docProps/app.xml"), self.MAX_XML_ENTRY_BYTES)
                    blocks.append(
                        MetadataBlock(
                            kind="OFFICE_APP_PROPERTIES",
                            offset=0,
                            length=len(app_bytes),
                            raw_bytes=app_bytes,
                            source_unit="docProps/app.xml",
                        )
                    )
                    self._parse_app_properties(app_bytes, units)

                for n_info in notes_files:
                    try:
                        n_bytes = _safe_zip_read(n_info, self.MAX_XML_ENTRY_BYTES)
                        self._validate_safe_xml(n_bytes)
                        root = ET.fromstring(n_bytes)
                        texts = [elem.text for elem in root.iter() if elem.tag.endswith("}t") and elem.text]
                        if texts:
                            notes_text = " ".join(texts).strip()
                            if notes_text:
                                blocks.append(
                                    MetadataBlock(
                                        kind="OFFICE_SPEAKER_NOTES",
                                        offset=n_info.header_offset,
                                        length=len(n_bytes),
                                        raw_bytes=notes_text.encode("utf-8"),
                                        source_unit=Path(n_info.filename).name,
                                    )
                                )
                    except Exception as e:
                        diagnostics.append(
                            Diagnostic(level="warning", message=f"Office speaker notes parse error in {n_info.filename}: {e}", source="office_reader", offset=n_info.header_offset)
                        )

        except Exception as e:
            diagnostics.append(
                Diagnostic(level="warning", message=f"Office package read error: {e}", source="office_reader", offset=0)
            )

        return units, blocks, diagnostics

    def _parse_core_properties(self, raw_xml: bytes, units: List[StructuralUnit]) -> None:
        try:
            self._validate_safe_xml(raw_xml)
            root = ET.fromstring(raw_xml)
            props = {}
            for child in root:
                tag_name = child.tag.split("}")[-1] if "}" in child.tag else child.tag
                if child.text:
                    props[tag_name] = child.text.strip()

            units.append(
                StructuralUnit(
                    name="DOCPROPS_CORE",
                    offset=0,
                    length=len(raw_xml),
                    data_offset=0,
                    data_length=len(raw_xml),
                    description=f"Core Properties: Creator={props.get('creator', 'Unknown')}, Modified={props.get('lastModifiedBy', 'Unknown')}",
                )
            )
        except Exception:
            pass

    def _parse_app_properties(self, raw_xml: bytes, units: List[StructuralUnit]) -> None:
        try:
            self._validate_safe_xml(raw_xml)
            root = ET.fromstring(raw_xml)
            props = {}
            for child in root:
                tag_name = child.tag.split("}")[-1] if "}" in child.tag else child.tag
                if child.text:
                    props[tag_name] = child.text.strip()

            slides = props.get("Slides", "0")
            hidden = props.get("HiddenSlides", "0")
            app_name = props.get("Application", "Unknown")
            units.append(
                StructuralUnit(
                    name="DOCPROPS_APP",
                    offset=0,
                    length=len(raw_xml),
                    data_offset=0,
                    data_length=len(raw_xml),
                    description=f"App Properties: App={app_name}, Slides={slides} (Hidden={hidden})",
                )
            )
        except Exception:
            pass
