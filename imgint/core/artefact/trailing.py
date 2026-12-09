"""Trailing data detection and payload type sniffing per SRD FR-4.5."""

from __future__ import annotations
import math
from collections import Counter
from dataclasses import dataclass
from typing import Optional, Union
from imgint.core.model.finding import Finding, Confidence, Provenance
from imgint.core.model.record import StructuralUnit
from imgint.core.source.reader import BoundedReader


@dataclass
class TrailingDataInfo:
    offset: int
    length: int
    shannon_entropy: float
    detected_payload_type: str
    preview_hex: str


class TrailingDataExtractor:
    """Analyzes trailing bytes appended past image datastream boundaries (FFD9 / IEND)."""

    MAX_ENTROPY_SAMPLE_BYTES = 2 * 1024 * 1024

    @staticmethod
    def analyze(
        trailing_unit: Union[StructuralUnit, BoundedReader],
        full_data: Union[bytes, BoundedReader, StructuralUnit],
        max_sample_bytes: int = MAX_ENTROPY_SAMPLE_BYTES,
    ) -> TrailingDataInfo:
        if isinstance(trailing_unit, BoundedReader) and isinstance(full_data, StructuralUnit):
            source: Union[bytes, BoundedReader] = trailing_unit
            unit = full_data
        else:
            unit = trailing_unit  # type: ignore[assignment]
            source = full_data  # type: ignore[assignment]

        offset = max(0, unit.offset)
        length = max(0, unit.length)

        if isinstance(source, BoundedReader):
            available = max(0, source.size - offset)
            actual_len = min(length, available)
            sample_target = min(actual_len, max_sample_bytes)
            chunk_size = max(1, min(source.max_read_size, 1024 * 1024))

            counts: Counter[int] = Counter()
            header_sample = bytearray()
            pos = offset
            remaining = sample_target
            total_sampled = 0

            while remaining > 0:
                to_read = min(remaining, chunk_size)
                chunk = source.read_bytes(pos, to_read)
                counts.update(chunk)
                if len(header_sample) < 256:
                    header_sample.extend(chunk[: 256 - len(header_sample)])
                pos += to_read
                remaining -= to_read
                total_sampled += len(chunk)

            if total_sampled == 0:
                raw_fallback = unit.payload or b""
                entropy = TrailingDataExtractor.compute_shannon_entropy(raw_fallback)
                sample_bytes = raw_fallback
            else:
                entropy = 0.0
                for count in counts.values():
                    p = count / total_sampled
                    entropy -= p * math.log2(p)
                sample_bytes = bytes(header_sample)

            payload_type = TrailingDataExtractor.sniff_payload_type(sample_bytes, entropy)
            preview = sample_bytes[:32].hex(" ").upper()
            return TrailingDataInfo(
                offset=offset,
                length=length,
                shannon_entropy=round(entropy, 3),
                detected_payload_type=payload_type,
                preview_hex=preview,
            )

        if offset >= len(source):
            raw_slice = unit.payload or b""
        else:
            raw_slice = source[offset : min(len(source), offset + min(length, max_sample_bytes))]

        entropy = TrailingDataExtractor.compute_shannon_entropy(raw_slice)
        payload_type = TrailingDataExtractor.sniff_payload_type(raw_slice, entropy)

        preview = raw_slice[:32].hex(" ").upper()
        return TrailingDataInfo(
            offset=offset,
            length=length,
            shannon_entropy=round(entropy, 3),
            detected_payload_type=payload_type,
            preview_hex=preview,
        )

    @staticmethod
    def compute_shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        total = len(data)
        entropy = 0.0
        for count in counts.values():
            p = count / total
            entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def sniff_payload_type(data: bytes, entropy: float) -> str:
        if len(data) >= 4 and data[:4] == b"PK\x03\x04":
            return "ZIP Archive / Polyglot"
        if len(data) >= 7 and (data[:7] == b"Rar!\x1a\x07\x00" or data[:8] == b"Rar!\x1a\x07\x01\x00"):
            return "RAR Archive"
        if len(data) >= 6 and data[:6] == b"7z\xbc\xaf\x27\x1c":
            return "7-Zip Archive"
        if len(data) >= 2 and data[:2] == b"MZ":
            return "Windows Executable / DLL (MZ header)"
        if len(data) >= 4 and data[:4] == b"\x7fELF":
            return "Linux ELF Binary"
        if len(data) >= 3 and data[:3] == b"\x1f\x8b\x08":
            return "GZIP Compressed Stream"

        try:
            sample = data[:min(len(data), 256)].decode("ascii")
            if all(c.isprintable() or c in "\r\n\t " for c in sample):
                return "Plaintext String / Script"
        except Exception:
            pass

        if entropy > 7.5:
            return "High-Entropy Data (Encrypted / Compressed / Steganographic Carrier)"
        elif entropy < 2.0:
            return "Low-Entropy Data (Zero Padding / Repetitive Pattern)"
        else:
            return "Structured Binary Payload"
