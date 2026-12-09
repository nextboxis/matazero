"""Adobe Photoshop (PSD) and Scalable Vector Graphics (SVG) container readers."""

from __future__ import annotations
import re
import struct
from typing import List, Tuple
from imgint.core.container.base import ContainerReader
from imgint.core.model.record import StructuralUnit, MetadataBlock, Diagnostic
from imgint.core.source.reader import BoundedReader, SourceBoundsError


class PsdContainerReader(ContainerReader):
    """Parses Adobe Photoshop (8BPS) containers and extracts 8BIM/IPTC, EXIF, and XMP resource blocks."""

    def handles(self, format_name: str) -> bool:
        return format_name == "PSD"

    def read(
        self, reader: BoundedReader
    ) -> Tuple[List[StructuralUnit], List[MetadataBlock], List[Diagnostic]]:
        units: List[StructuralUnit] = []
        blocks: List[MetadataBlock] = []
        diagnostics: List[Diagnostic] = []

        size = reader.size
        if size < 26 or reader.read_bytes(0, 4) != b"8BPS":
            diagnostics.append(
                Diagnostic(level="error", message="Invalid or truncated PSD header (< 26 bytes)", source="psd_reader", offset=0)
            )
            return units, blocks, diagnostics

        version = reader.read_u16_be(4)
        channels = reader.read_u16_be(12)
        height = reader.read_u32_be(14)
        width = reader.read_u32_be(18)
        depth = reader.read_u16_be(22)
        color_mode = reader.read_u16_be(24)

        units.append(
            StructuralUnit(
                name="PSD_HEADER",
                offset=0,
                length=26,
                data_offset=0,
                data_length=26,
                description=f"PSD v{version} Header ({width}x{height} px, {channels} ch, {depth}-bit, mode={color_mode})",
            )
        )

        offset = 26
        if offset + 4 <= size:
            color_len = reader.read_u32_be(offset)
            actual_color_len = min(color_len, max(0, size - (offset + 4)))
            units.append(
                StructuralUnit(
                    name="COLOR_MODE_DATA",
                    offset=offset,
                    length=4 + actual_color_len,
                    data_offset=offset + 4,
                    data_length=actual_color_len,
                    description=f"PSD Color Mode Data ({actual_color_len} bytes)",
                )
            )
            offset += 4 + actual_color_len

        if offset + 4 <= size:
            res_len = reader.read_u32_be(offset)
            res_data_offset = offset + 4
            actual_res_len = min(res_len, max(0, size - res_data_offset), reader.max_read_size)
            res_bytes = reader.read_bytes(res_data_offset, actual_res_len) if actual_res_len > 0 else b""
            units.append(
                StructuralUnit(
                    name="IMAGE_RESOURCES",
                    offset=offset,
                    length=4 + actual_res_len,
                    data_offset=res_data_offset,
                    data_length=actual_res_len,
                    description=f"PSD 8BIM Image Resources ({actual_res_len} bytes)",
                    payload=res_bytes[:4096],
                )
            )
            if res_bytes:
                blocks.append(
                    MetadataBlock(
                        kind="IPTC_8BIM",
                        offset=res_data_offset,
                        length=actual_res_len,
                        raw_bytes=res_bytes,
                        source_unit="PSD_IMAGE_RESOURCES",
                    )
                )
                self._extract_embedded_exif_xmp(res_bytes, res_data_offset, blocks)

        return units, blocks, diagnostics

    MAX_8BIM_RESOURCES = 512

    @staticmethod
    def _extract_embedded_exif_xmp(
        data: bytes, base_offset: int, blocks: List[MetadataBlock]
    ) -> None:
        size = len(data)
        curr = 0
        parsed_count = 0
        while curr + 12 <= size and parsed_count < PsdContainerReader.MAX_8BIM_RESOURCES:
            if data[curr : curr + 4] != b"8BIM":
                next_8bim = data.find(b"8BIM", curr + 1)
                if next_8bim == -1:
                    break
                curr = next_8bim
                continue
            parsed_count += 1
            res_id = struct.unpack(">H", data[curr + 4 : curr + 6])[0]
            name_len = data[curr + 6]
            name_total = (1 + name_len + 1) & ~1
            val_size_off = curr + 6 + name_total
            if val_size_off + 4 > size:
                break
            val_size = struct.unpack(">I", data[val_size_off : val_size_off + 4])[0]
            val_off = val_size_off + 4
            if val_off + val_size > size:
                val_size = max(0, size - val_off)
            payload = data[val_off : val_off + val_size]
            if res_id in (0x0422, 0x0423) and payload:
                blocks.append(
                    MetadataBlock(
                        kind="EXIF",
                        offset=base_offset + val_off,
                        length=len(payload),
                        raw_bytes=payload,
                        source_unit=f"PSD_8BIM_0x{res_id:04X}",
                    )
                )
            elif res_id == 0x0424 and payload:
                blocks.append(
                    MetadataBlock(
                        kind="XMP",
                        offset=base_offset + val_off,
                        length=len(payload),
                        raw_bytes=payload,
                        source_unit="PSD_8BIM_XMP",
                    )
                )
            elif res_id == 0x040F and payload:
                blocks.append(
                    MetadataBlock(
                        kind="ICC",
                        offset=base_offset + val_off,
                        length=len(payload),
                        raw_bytes=payload,
                        source_unit="PSD_8BIM_ICC",
                    )
                )
            curr = val_off + ((val_size + 1) & ~1)


class SvgContainerReader(ContainerReader):
    """Safely inspects SVG XML image containers for embedded XMP metadata and active XSS/XXE payloads."""

    MAX_SVG_BYTES = 2 * 1024 * 1024

    _SVG_ACTIVE_TAG_RE = re.compile(
        r"<\s*(?:[a-z0-9_-]+:)?(?:script|foreignobject|iframe|object|embed|handler)\b",
        re.IGNORECASE,
    )
    _SVG_EVENT_ATTR_RE = re.compile(
        r"\bon[a-z]{2,30}\s*=",
        re.IGNORECASE,
    )
    _SVG_DANGEROUS_URI_RE = re.compile(
        r"(?:javascript|vbscript)\s*:|data\s*:\s*(?:text/html|image/svg\+xml|application/xhtml)",
        re.IGNORECASE,
    )
    _SVG_ANIMATE_HREF_RE = re.compile(
        r"<\s*(?:[a-z0-9_-]+:)?(?:animate|set)\b[^>]*attributename\s*=\s*['\"]?\s*(?:xlink:)?href\b",
        re.IGNORECASE | re.DOTALL,
    )

    def handles(self, format_name: str) -> bool:
        return format_name == "SVG"

    def read(
        self, reader: BoundedReader
    ) -> Tuple[List[StructuralUnit], List[MetadataBlock], List[Diagnostic]]:
        import html as _html

        units: List[StructuralUnit] = []
        blocks: List[MetadataBlock] = []
        diagnostics: List[Diagnostic] = []

        read_len = min(reader.size, self.MAX_SVG_BYTES)
        raw_bytes = reader.read_bytes(0, read_len)

        if reader.size > self.MAX_SVG_BYTES:
            diagnostics.append(
                Diagnostic(
                    level="warning",
                    message=f"SVG exceeds {self.MAX_SVG_BYTES:,}-byte inspection cap ({reader.size:,} bytes); trailing content was not scanned",
                    source="svg_reader",
                    offset=self.MAX_SVG_BYTES,
                )
            )

        units.append(
            StructuralUnit(
                name="SVG_DOCUMENT",
                offset=0,
                length=reader.size,
                data_offset=0,
                data_length=read_len,
                description=f"SVG XML Vector Document ({reader.size:,} bytes)",
                payload=raw_bytes[:4096],
            )
        )

        normalized_upper = raw_bytes.replace(b"\x00", b"").upper()
        if any(tok in normalized_upper for tok in (b"<!DOCTYPE", b"<!ENTITY", b"<!ELEMENT", b"<!ATTLIST")):
            diagnostics.append(
                Diagnostic(
                    level="warning",
                    message="SVG contains DTD/ENTITY declaration (potential XXE or Billion Laughs vector)",
                    source="svg_reader",
                    offset=0,
                )
            )

        try:
            if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
                text = raw_bytes.decode("utf-16", errors="replace")
            else:
                text = raw_bytes.decode("utf-8", errors="replace")
        except Exception:
            text = ""

        unescaped_text = _html.unescape(text)
        compact_uri_text = re.sub(r"[\x00-\x1f\t\r\n]+", "", unescaped_text)
        if (
            self._SVG_ACTIVE_TAG_RE.search(unescaped_text)
            or self._SVG_EVENT_ATTR_RE.search(unescaped_text)
            or self._SVG_DANGEROUS_URI_RE.search(compact_uri_text)
            or self._SVG_ANIMATE_HREF_RE.search(unescaped_text)
        ):
            diagnostics.append(
                Diagnostic(
                    level="warning",
                    message="SVG contains embedded executable script, dangerous URI, or DOM event handler (Stored XSS vector)",
                    source="svg_reader",
                    offset=0,
                )
            )

        # Linear-time XMP extraction (avoids O(N^2) regex backtracking DoS on malformed SVG)
        try:
            lower_text = text.lower()
            for open_tok, close_tok in (("<x:xmpmeta", "</x:xmpmeta>"), ("<rdf:rdf", "</rdf:rdf>")):
                start_idx = lower_text.find(open_tok)
                if start_idx != -1:
                    end_idx = lower_text.find(close_tok, start_idx)
                    if end_idx != -1:
                        xmp_slice = text[start_idx : end_idx + len(close_tok)]
                        xmp_bytes = xmp_slice.encode("utf-8")
                        blocks.append(
                            MetadataBlock(
                                kind="XMP",
                                offset=len(text[:start_idx].encode("utf-8")),
                                length=len(xmp_bytes),
                                raw_bytes=xmp_bytes,
                                source_unit="SVG_METADATA_XMP",
                            )
                        )
                        break
        except Exception:
            pass

        return units, blocks, diagnostics
