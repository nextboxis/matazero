"""Carver for extracting embedded motion video streams."""

from __future__ import annotations
import re
from pathlib import Path
from typing import Optional

from imgint.core.motion.detector import MotionPhotoDetector, MotionPhotoInfo
from imgint.core.source.reader import BoundedReader


class MotionPhotoCarver:
    """Carves embedded MP4/HEVC video streams from motion photos."""

    @classmethod
    def carve(
        cls,
        target_path: str | Path,
        output_dir: Optional[str | Path] = None,
        output_file: Optional[str | Path] = None,
    ) -> MotionPhotoInfo:
        p = Path(target_path)
        info = MotionPhotoDetector.detect(p)

        if not info.is_motion_photo or info.video_offset is None or info.video_size_bytes is None:
            return info

        if output_file:
            raw_dest = Path(output_file)
            if raw_dest.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink output path: {raw_dest}")
            dest_parent = raw_dest.parent.resolve()
            dest_parent.mkdir(parents=True, exist_ok=True)
            dest_path = raw_dest.resolve()
            if not dest_path.is_relative_to(dest_parent):
                raise ValueError(f"Unsafe carved motion path: {raw_dest}")
        else:
            out_folder_raw = Path(output_dir or "./carved_motion")
            if out_folder_raw.is_symlink():
                raise ValueError(f"Refusing to carve into symlink directory: {out_folder_raw}")
            out_folder = out_folder_raw.resolve()
            out_folder.mkdir(parents=True, exist_ok=True)
            ext = ".mov" if (info.video_codec_brand or "").strip() == "qt" else ".mp4"
            safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", p.stem).replace("..", "_").strip("._") or "evidence"
            candidate = out_folder / f"{safe_stem}_motion{ext}"
            if candidate.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink output path: {candidate}")
            dest_path = candidate.resolve()
            if not dest_path.is_relative_to(out_folder):
                raise ValueError(f"Unsafe carved motion path: {candidate}")

        with BoundedReader(p) as reader:
            chunk_size = max(1, min(reader.max_read_size, 1024 * 1024))
            pos = info.video_offset
            remaining = min(info.video_size_bytes, max(0, reader.size - pos))
            with open(dest_path, "wb") as f:
                while remaining > 0:
                    to_read = min(remaining, chunk_size)
                    f.write(reader.read_bytes(pos, to_read))
                    pos += to_read
                    remaining -= to_read

        info.carved_path = str(dest_path)
        return info
