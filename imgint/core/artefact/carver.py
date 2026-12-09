"""Automatic payload carver for trailing data, polyglots, and embedded archives per FR-4.5."""

from __future__ import annotations
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional
from imgint.core.source.reader import BoundedReader
from imgint.core.model.record import StructuralUnit


@dataclass
class CarvedPayload:
    source_file: str
    output_path: str
    offset: int
    size: int
    payload_type: str
    sha256: str


class PayloadCarver:
    """Carves hidden or trailing payload archives from container streams."""

    PAYLOAD_EXTENSIONS = {
        "ZIP Archive": "zip",
        "RAR Archive": "rar",
        "7z Archive": "7z",
        "Windows Executable (PE)": "exe.carved",
        "Linux ELF Executable": "elf",
        "GZIP Archive": "gz",
        "BZIP2 Archive": "bz2",
    }

    @classmethod
    def identify_type(cls, data: bytes) -> tuple[str, str]:
        if data.startswith(b"PK\x03\x04"):
            return "ZIP Archive", "zip"
        elif data.startswith(b"Rar!\x1a\x07"):
            return "RAR Archive", "rar"
        elif data.startswith(b"7z\xbc\xaf\x27\x1c"):
            return "7z Archive", "7z"
        elif data.startswith(b"MZ"):
            return "Windows Executable (PE)", "exe.carved"
        elif data.startswith(b"\x7fELF"):
            return "Linux ELF Executable", "elf"
        elif data.startswith(b"\x1f\x8b"):
            return "GZIP Archive", "gz"
        elif data.startswith(b"BZh"):
            return "BZIP2 Archive", "bz2"
        return "Unknown Binary Payload", "bin"

    @classmethod
    def carve_trailing_payload(
        cls,
        reader: BoundedReader,
        units: List[StructuralUnit],
        out_dir: Path | str,
    ) -> Optional[CarvedPayload]:
        """Check for trailing data past final EOI/IEND and carve out to out_dir."""
        if not units:
            return None

        trailing_unit = next((u for u in units if u.name == "TRAILING_DATA"), None)
        if trailing_unit:
            terminal_offset = trailing_unit.offset
            trailing_len = trailing_unit.length
        else:
            non_trailing = [u for u in units if u.name != "TRAILING_DATA"]
            if not non_trailing:
                return None
            last_unit = max(non_trailing, key=lambda u: u.offset + u.length)
            terminal_offset = last_unit.offset + last_unit.length
            trailing_len = reader.size - terminal_offset

        if trailing_len <= 0 or terminal_offset >= reader.size:
            return None

        actual_trailing_len = min(trailing_len, reader.size - terminal_offset)
        header_len = min(actual_trailing_len, 64, reader.max_read_size)
        header_bytes = reader.read_bytes(terminal_offset, header_len)
        p_name, p_ext = cls.identify_type(header_bytes)

        out_raw = Path(out_dir)
        if out_raw.is_symlink():
            raise ValueError(f"Refusing to carve into symlink directory: {out_raw}")
        out_directory = out_raw.resolve()
        out_directory.mkdir(parents=True, exist_ok=True)

        raw_stem = reader.path.stem if reader.path else "evidence"
        source_stem = re.sub(r"[^A-Za-z0-9._-]", "_", raw_stem).replace("..", "_").strip("._") or "evidence"
        candidate = out_directory / f"{source_stem}_carved_0x{terminal_offset:X}.{p_ext}"
        if candidate.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink output path: {candidate}")
        out_file = candidate.resolve()
        if not out_file.is_relative_to(out_directory):
            raise ValueError(f"Refusing path traversal outside destination: {candidate}")

        chunk_size = max(1, min(reader.max_read_size, 1024 * 1024))
        hasher = hashlib.sha256()
        pos = terminal_offset
        remaining = actual_trailing_len

        with open(out_file, "wb") as f:
            while remaining > 0:
                to_read = min(remaining, chunk_size)
                chunk = reader.read_bytes(pos, to_read)
                f.write(chunk)
                hasher.update(chunk)
                pos += to_read
                remaining -= to_read

        payload_hash = hasher.hexdigest()

        return CarvedPayload(
            source_file=str(reader.path) if reader.path else "memory_stream",
            output_path=str(out_file),
            offset=terminal_offset,
            size=actual_trailing_len,
            payload_type=p_name,
            sha256=payload_hash,
        )
