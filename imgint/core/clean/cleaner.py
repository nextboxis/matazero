"""Lossless metadata stripper for self-audit privacy cleaning per SRD FR-12 and FR-10.9."""

from __future__ import annotations
import os
import struct
import tempfile
from pathlib import Path
from typing import Optional, Tuple
from imgint.core.sniff.detector import FormatDetector
from imgint.core.source.reader import BoundedReader


class MetadataCleaner:
    """Removes metadata chunks without re-encoding image stream bytes."""

    @classmethod
    def clean_file(
        cls, input_path: str | Path, output_path: Optional[str | Path] = None
    ) -> Tuple[bytes, int, int]:
        """Cleans metadata from input file.

        Returns:
            (cleaned_bytes, original_size, cleaned_size)
        """
        in_p = Path(input_path).resolve()
        if output_path is not None:
            out_p_check = Path(output_path)
            if out_p_check.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink output path: {out_p_check}")
            if out_p_check.resolve() == in_p:
                raise ValueError(f"Refusing in-place overwrite of input file: {out_p_check}")

        with BoundedReader(input_path) as reader:
            detected = FormatDetector.detect(reader)
            data = reader.get_all_bytes()

        if detected.format_name == "JPEG":
            cleaned = cls._clean_jpeg(data)
        elif detected.format_name == "PNG":
            cleaned = cls._clean_png(data)
        elif detected.format_name in ("WEBP", "RIFF"):
            cleaned = cls._clean_webp(data)
        else:
            raise ValueError(f"Format {detected.format_name} not supported for metadata cleaning")

        orig_size = len(data)
        clean_size = len(cleaned)

        if output_path:
            out_p = Path(output_path)
            if out_p.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink output path: {out_p}")
            out_resolved = out_p.resolve()
            if out_resolved == in_p:
                raise ValueError(f"Refusing in-place overwrite of input file: {out_p}")
            parent_dir = out_resolved.parent
            if not out_resolved.is_relative_to(parent_dir):
                raise ValueError(f"Invalid output path: {out_p}")
            parent_dir.mkdir(parents=True, exist_ok=True)
            tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{out_resolved.name}.", suffix=".tmp", dir=str(parent_dir))
            tmp_p = Path(tmp_name)
            try:
                with os.fdopen(tmp_fd, "wb") as f:
                    f.write(cleaned)
                os.replace(tmp_p, out_resolved)
            except Exception:
                try:
                    tmp_p.unlink(missing_ok=True)
                except Exception:
                    pass
                raise

        return cleaned, orig_size, clean_size

    @classmethod
    def _clean_jpeg(cls, data: bytes) -> bytes:
        """Strips APP1-APP15 segments while preserving DQT, DHT, SOF, SOS image stream."""
        if len(data) < 2 or data[:2] != b"\xFF\xD8":
            return data

        out = bytearray(b"\xFF\xD8")
        offset = 2
        size = len(data)

        ALLOWED_MARKERS = {
            0xE0, 0xEE, 0xDB, 0xC4, 0xCC,
            0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
            0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
            0xDD, 0xDA,
        }

        while offset < size:
            if data[offset] != 0xFF:
                offset += 1
                continue

            while offset + 1 < size and data[offset + 1] == 0xFF:
                offset += 1

            if offset + 1 >= size:
                break

            marker = data[offset + 1]
            if marker == 0xD9:
                out.extend(b"\xFF\xD9")
                break

            if marker == 0x00 or (0xD0 <= marker <= 0xD7) or marker == 0x01:
                if marker != 0x00:
                    out.extend(data[offset : offset + 2])
                offset += 2
                continue

            if marker == 0xDA:
                if offset + 4 > size:
                    break
                seg_len = struct.unpack(">H", data[offset + 2 : offset + 4])[0]
                if seg_len < 2 or offset + 2 + seg_len > size:
                    break
                scan_pos = offset + 2 + seg_len
                while scan_pos < size:
                    ff_idx = data.find(b"\xFF", scan_pos)
                    if ff_idx == -1:
                        scan_pos = size
                        break
                    m_idx = ff_idx + 1
                    while m_idx < size and data[m_idx] == 0xFF:
                        m_idx += 1
                    if m_idx >= size:
                        scan_pos = size
                        break
                    next_marker = data[m_idx]
                    if next_marker == 0x00 or (0xD0 <= next_marker <= 0xD7):
                        scan_pos = m_idx + 1
                        continue
                    scan_pos = ff_idx
                    break
                out.extend(data[offset:scan_pos])
                offset = scan_pos
                continue

            if offset + 4 > size:
                break

            seg_len = struct.unpack(">H", data[offset + 2 : offset + 4])[0]
            if seg_len < 2:
                break
            total_seg_len = 2 + seg_len
            if offset + total_seg_len > size:
                break

            if marker == 0xE0:
                payload = data[offset + 4 : offset + total_seg_len]
                # Keep only clean JFIF APP0 header with any embedded RGB thumbnail stripped; drop JFXX/unknown APP0.
                if payload.startswith(b"JFIF\x00") and len(payload) >= 14:
                    clean_jfif_payload = payload[:12] + b"\x00\x00"
                    out.extend(b"\xFF\xE0\x00\x10")
                    out.extend(clean_jfif_payload)
            elif marker in ALLOWED_MARKERS:
                out.extend(data[offset : offset + total_seg_len])

            offset += total_seg_len

        return bytes(out)

    @classmethod
    def _clean_png(cls, data: bytes) -> bytes:
        """Strips auxiliary metadata chunks from PNG while preserving IHDR, PLTE, IDAT, IEND."""
        if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
            return data

        out = bytearray(b"\x89PNG\r\n\x1a\n")
        offset = 8
        size = len(data)

        CRITICAL_CHUNKS = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB"}

        while offset + 8 <= size:
            chunk_len = struct.unpack(">I", data[offset : offset + 4])[0]
            chunk_type = data[offset + 4 : offset + 8]
            total_chunk_len = 12 + chunk_len

            if offset + total_chunk_len > size:
                break

            if chunk_type in CRITICAL_CHUNKS:
                out.extend(data[offset : offset + total_chunk_len])

            offset += total_chunk_len
            if chunk_type == b"IEND":
                break

        return bytes(out)

    @classmethod
    def _clean_webp(cls, data: bytes) -> bytes:
        """Strips EXIF, XMP, and ICCP metadata chunks from WebP/RIFF containers."""
        if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
            return data

        out_chunks = bytearray()
        offset = 12
        size = len(data)
        riff_end = min(size, 8 + struct.unpack("<I", data[4:8])[0])
        METADATA_CHUNKS = {b"EXIF", b"XMP ", b"ICCP"}

        while offset + 8 <= riff_end:
            chunk_fourcc = data[offset : offset + 4]
            chunk_len = struct.unpack("<I", data[offset + 4 : offset + 8])[0]
            padded_len = chunk_len + (chunk_len % 2)
            total_len = 8 + padded_len

            if offset + total_len > riff_end:
                if chunk_fourcc not in METADATA_CHUNKS:
                    out_chunks.extend(data[offset:riff_end])
                break

            if chunk_fourcc not in METADATA_CHUNKS:
                chunk_bytes = bytearray(data[offset : offset + total_len])
                if chunk_fourcc == b"VP8X" and len(chunk_bytes) >= 12:
                    # Clear ICCP (0x20), EXIF (0x08), and XMP (0x04) feature flags in VP8X header
                    chunk_bytes[8] &= ~0x2C
                out_chunks.extend(chunk_bytes)

            offset += total_len

        total_riff_size = 4 + len(out_chunks)
        result = bytearray(b"RIFF")
        result.extend(struct.pack("<I", total_riff_size))
        result.extend(b"WEBP")
        result.extend(out_chunks)
        return bytes(result)
