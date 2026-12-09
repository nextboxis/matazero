"""RIFF / WebP container reader."""

from __future__ import annotations
import struct
from typing import List, Tuple
from imgint.core.container.base import ContainerReader
from imgint.core.model.record import StructuralUnit, MetadataBlock, Diagnostic
from imgint.core.source.reader import BoundedReader, SourceBoundsError


class RiffContainerReader(ContainerReader):
    """Parses RIFF/WebP chunks into StructuralUnits and MetadataBlocks."""

    def handles(self, format_name: str) -> bool:
        return format_name == "WEBP"

    def read(
        self, reader: BoundedReader
    ) -> Tuple[List[StructuralUnit], List[MetadataBlock], List[Diagnostic]]:
        units: List[StructuralUnit] = []
        blocks: List[MetadataBlock] = []
        diagnostics: List[Diagnostic] = []

        size = reader.size
        if size < 12:
            diagnostics.append(
                Diagnostic(level="error", message="RIFF file too small (< 12 bytes)", source="riff_reader", offset=0)
            )
            return units, blocks, diagnostics

        header = reader.read_bytes(0, 12)
        if header[:4] != b"RIFF" or header[8:12] != b"WEBP":
            diagnostics.append(
                Diagnostic(level="error", message="Not a valid RIFF/WEBP container", source="riff_reader", offset=0)
            )
            return units, blocks, diagnostics

        riff_payload_size = reader.read_u32_le(4)
        riff_end = min(size, 8 + riff_payload_size) if riff_payload_size >= 4 else size

        units.append(
            StructuralUnit(
                name="RIFF_HEADER",
                offset=0,
                length=12,
                data_offset=0,
                data_length=12,
                description=f"RIFF/WEBP Header (Declared container size: {8 + riff_payload_size:,} bytes)",
            )
        )

        offset = 12
        METADATA_FOURCCS = {"EXIF", "XMP", "ICCP"}
        while offset < riff_end:
            try:
                reader.check_unit_budget()
            except SourceBoundsError as e:
                diagnostics.append(
                    Diagnostic(level="warning", message=str(e), source="riff_reader", offset=offset)
                )
                break

            if offset + 8 > riff_end:
                break

            fourcc_bytes = reader.read_bytes(offset, 4)
            fourcc = fourcc_bytes.decode("ascii", errors="replace")
            fourcc_clean = fourcc.strip()
            chunk_size = reader.read_u32_le(offset + 4)
            padded_size = (chunk_size + 1) & ~1
            total_len = 8 + padded_size

            data_offset = offset + 8
            data_len = min(chunk_size, riff_end - data_offset) if data_offset <= riff_end else 0

            if fourcc_clean in METADATA_FOURCCS:
                read_len = min(data_len, reader.max_read_size)
                payload_bytes = reader.read_bytes(data_offset, read_len) if read_len > 0 else b""
                unit_payload = payload_bytes[:4096]
            else:
                unit_payload = reader.read_bytes(data_offset, min(data_len, 4096)) if data_len > 0 else b""
                payload_bytes = unit_payload

            units.append(
                StructuralUnit(
                    name=f"RIFF_{fourcc_clean}",
                    offset=offset,
                    length=min(total_len, riff_end - offset),
                    data_offset=data_offset,
                    data_length=data_len,
                    description=f"WebP Chunk {fourcc}",
                    payload=unit_payload,
                )
            )

            if fourcc_clean == "EXIF":
                raw_exif = payload_bytes
                if raw_exif.startswith(b"Exif\x00\x00"):
                    raw_exif = raw_exif[6:]
                blocks.append(
                    MetadataBlock(
                        kind="EXIF",
                        offset=data_offset,
                        length=len(raw_exif),
                        raw_bytes=raw_exif,
                        source_unit="WEBP_EXIF",
                    )
                )
            elif fourcc_clean == "XMP":
                blocks.append(
                    MetadataBlock(
                        kind="XMP",
                        offset=data_offset,
                        length=len(payload_bytes),
                        raw_bytes=payload_bytes,
                        source_unit="WEBP_XMP",
                    )
                )
            elif fourcc_clean == "ICCP":
                blocks.append(
                    MetadataBlock(
                        kind="ICC",
                        offset=data_offset,
                        length=len(payload_bytes),
                        raw_bytes=payload_bytes,
                        source_unit="WEBP_ICCP",
                    )
                )

            if total_len <= 0:
                break
            offset += total_len

        if riff_end < size:
            trailing_len = size - riff_end
            units.append(
                StructuralUnit(
                    name="TRAILING_DATA",
                    offset=riff_end,
                    length=trailing_len,
                    data_offset=riff_end,
                    data_length=trailing_len,
                    description=f"Appended trailing bytes ({trailing_len} bytes) after RIFF/WebP container",
                    payload=reader.read_bytes(riff_end, min(trailing_len, 4096)),
                )
            )

        return units, blocks, diagnostics
