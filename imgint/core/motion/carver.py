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

        with BoundedReader(p) as reader:
            read_len = min(info.video_size_bytes, reader.max_read_size)
            video_bytes = reader.read_bytes(info.video_offset, read_len)

        if output_file:
            dest_path = Path(output_file)
            if dest_path.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink output path: {dest_path}")
            dest_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            out_folder = Path(output_dir or "./carved_motion").resolve()
            out_folder.mkdir(parents=True, exist_ok=True)
            ext = ".mov" if info.video_codec_brand == "qt  " else ".mp4"
            safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", p.stem) or "evidence"
            dest_path = (out_folder / f"{safe_stem}_motion{ext}").resolve()
            if not dest_path.is_relative_to(out_folder) or dest_path.is_symlink():
                raise ValueError(f"Unsafe carved motion path: {dest_path}")

        dest_path.write_bytes(video_bytes)
        info.carved_path = str(dest_path)
        return info
