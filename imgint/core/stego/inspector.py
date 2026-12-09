"""Steganography, bitplane slicing, and statistical anomaly inspector."""

from __future__ import annotations
import logging
import math
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from imgint.core.sandbox.process import SandboxRunner

logger = logging.getLogger(__name__)


@dataclass
class StegoAnalysisResult:
    target_file: str
    file_size_bytes: int
    dimensions: Dict[str, Any]
    bitplane_entropies: Dict[str, Dict[str, Any]]
    chi_square_stats: Dict[str, Any]
    lsb_bit_density: float
    stego_risk_score: float
    stego_verdict: str
    risk_level: str
    indicators: List[str]
    saved_bitplane_files: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class StegoInspector:
    """Performs deep multi-channel bitplane slicing, Chi-Square PoV attacks, and LSB analysis."""

    @classmethod
    def inspect(
        cls,
        target_path: str | Path,
        save_bitplanes_dir: Optional[str | Path] = None,
    ) -> StegoAnalysisResult:
        p = Path(target_path)
        size_bytes = p.stat().st_size

        sandbox_res = SandboxRunner.run_decode_tasks(
            str(p),
            tasks=["dimensions", "entropy", "chi_square", "bitplane_slice"]
        )

        if not sandbox_res.get("success"):
            raise RuntimeError(f"Sandboxed steganography inspection failed: {sandbox_res.get('error')}")

        tasks = sandbox_res.get("tasks", {})
        dims = tasks.get("dimensions", {})
        entropy_data = tasks.get("entropy", {})
        chi_data = tasks.get("chi_square", {})
        bitplane_data = tasks.get("bitplane_slice", {})

        lsb_density = entropy_data.get("lsb_bit_density", 0.5)

        indicators: List[str] = []
        risk_score = 0.1

        high_entropy_lsb_channels = []
        for ch, planes in bitplane_data.items():
            plane_0 = planes.get("plane_0", {})
            ent = plane_0.get("entropy", 0.0)
            density = plane_0.get("bit_density", 0.5)
            if ent > 0.99 and 0.45 <= density <= 0.55:
                high_entropy_lsb_channels.append(ch)

        if len(high_entropy_lsb_channels) >= 2:
            risk_score += 0.35
            indicators.append(
                f"Maximum LSB Shannon entropy (H > 0.99) and 50% density across {', '.join(high_entropy_lsb_channels)} channels (indicative of pseudo-random encrypted payload)."
            )
        elif len(high_entropy_lsb_channels) == 1:
            risk_score += 0.15
            indicators.append(
                f"High LSB Shannon entropy in {high_entropy_lsb_channels[0]} channel."
            )

        uniform_pov_channels = []
        for ch, stat in chi_data.items():
            if stat.get("uniform_lsb_pairing_suspected"):
                uniform_pov_channels.append(ch)

        if uniform_pov_channels:
            risk_score += 0.4
            indicators.append(
                f"Chi-Square Pair-of-Values test indicates artificial LSB equalization in {', '.join(uniform_pov_channels)} channels (PoV p-value anomaly)."
            )

        for ch, planes in bitplane_data.items():
            ent_0 = planes.get("plane_0", {}).get("entropy", 0.0)
            ent_1 = planes.get("plane_1", {}).get("entropy", 0.0)
            if ent_0 > 0.98 and ent_1 < 0.70:
                risk_score += 0.2
                indicators.append(
                    f"Sharp entropy discontinuity between Plane 0 (H={ent_0}) and Plane 1 (H={ent_1}) in {ch} channel."
                )

        risk_score = max(0.0, min(1.0, risk_score))

        if risk_score >= 0.7:
            verdict = "SUSPECTED_COVERT_STEGANOGRAPHY"
            risk_level = "HIGH"
        elif risk_score >= 0.4:
            verdict = "POSSIBLE_LSB_MANIPULATION"
            risk_level = "MEDIUM"
        else:
            verdict = "CLEAN_NATURAL_ENTROPY"
            risk_level = "LOW"
            if not indicators:
                indicators.append("Normal natural spatial variance; no artificial LSB pairing or entropy spikes detected.")

        saved_files = []
        if save_bitplanes_dir:
            out_dir = Path(save_bitplanes_dir)
            if out_dir.is_symlink():
                raise ValueError(f"Refusing to write bitplanes to symlink directory: {out_dir}")
            out_dir.mkdir(parents=True, exist_ok=True)
            saved_files = cls._export_bitplane_images(p, out_dir)

        return StegoAnalysisResult(
            target_file=str(p),
            file_size_bytes=size_bytes,
            dimensions=dims,
            bitplane_entropies=bitplane_data,
            chi_square_stats=chi_data,
            lsb_bit_density=lsb_density,
            stego_risk_score=round(risk_score, 2),
            stego_verdict=verdict,
            risk_level=risk_level,
            indicators=indicators,
            saved_bitplane_files=saved_files,
        )

    @classmethod
    def _sanitize_stem(cls, stem: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._")
        if not safe:
            safe = "image"
        return safe[:120]

    @classmethod
    def _export_bitplane_images(cls, src_path: Path, out_dir: Path) -> List[str]:
        if out_dir.is_symlink():
            raise ValueError(f"Refusing to write bitplanes to symlink directory: {out_dir}")

        saved = []
        try:
            from PIL import Image
            import numpy as np

            Image.MAX_IMAGE_PIXELS = 64_000_000
            with Image.open(src_path) as raw_img:
                if raw_img.width * raw_img.height > 64_000_000:
                    raise ValueError(
                        f"Image dimensions ({raw_img.width}x{raw_img.height}) exceed bitplane export cap (64,000,000 pixels)."
                    )
                img = raw_img.convert("RGB")
            try:
                arr = np.array(img)
            finally:
                img.close()

            base_name = cls._sanitize_stem(src_path.stem)
            resolved_out_dir = out_dir.resolve()

            for c_idx, c_name in enumerate(["red", "green", "blue"]):
                for p in [0, 7]:
                    bit_plane = ((arr[..., c_idx] >> p) & 1) * 255
                    plane_img = Image.fromarray(bit_plane.astype(np.uint8), mode="L")
                    f_name = f"{base_name}_{c_name}_plane{p}.png"
                    dest = out_dir / f_name
                    if dest.is_symlink():
                        raise ValueError(f"Refusing to overwrite symlink output path: {dest}")
                    if dest.resolve().parent != resolved_out_dir:
                        raise ValueError(f"Refusing to write bitplane outside output directory: {dest}")
                    plane_img.save(dest)
                    saved.append(str(dest))
        except ValueError:
            raise
        except Exception as e:
            logger.warning("Failed to export bitplane images for %s: %s", src_path, e)
        return saved
