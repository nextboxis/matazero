"""Sandboxed child worker process executing decode-requiring analysers per ADR-004."""

from __future__ import annotations
import json
import sys
import os
import io
from pathlib import Path
from typing import Any, Dict


def process_decode_tasks(input_data: Dict[str, Any]) -> Dict[str, Any]:
    """Decodes pixel data inside isolated child process and computes visual signals."""
    results: Dict[str, Any] = {"success": True, "tasks": {}}
    file_path = input_data.get("file_path")
    raw_bytes = input_data.get("raw_bytes")
    tasks = input_data.get("tasks", ["dimensions", "phashes", "dominant_colors", "entropy"])

    try:
        from PIL import Image, ImageStat
        import imagehash
        import numpy as np

        Image.MAX_IMAGE_PIXELS = 64_000_000

        img = None
        if file_path and os.path.exists(file_path):
            img = Image.open(file_path)
        elif raw_bytes:
            import base64
            img = Image.open(io.BytesIO(base64.b64decode(raw_bytes)))
        else:
            return {"success": False, "error": "No file path or raw bytes provided"}

        img_rgb = img.convert("RGB")
        width, height = img.size

        if "dimensions" in tasks:
            try:
                results["tasks"]["dimensions"] = {
                    "width": width,
                    "height": height,
                    "aspect_ratio": round(width / max(1, height), 3),
                    "mode": img.mode,
                }
            except Exception as e:
                results["tasks"]["dimensions"] = {"error": str(e)}

        if "phashes" in tasks:
            try:
                ahash = str(imagehash.average_hash(img))
                dhash = str(imagehash.dhash(img))
                phash = str(imagehash.phash(img))
                results["tasks"]["phashes"] = {
                    "ahash": ahash,
                    "dhash": dhash,
                    "phash": phash,
                }
            except Exception as e:
                results["tasks"]["phashes"] = {"error": str(e)}

        if "dominant_colors" in tasks:
            try:
                small = img_rgb.resize((64, 64))
                stat = ImageStat.Stat(small)
                mean_rgb = [int(x) for x in stat.mean[:3]]
                hex_color = f"#{mean_rgb[0]:02X}{mean_rgb[1]:02X}{mean_rgb[2]:02X}"
                results["tasks"]["dominant_colors"] = {
                    "mean_rgb": mean_rgb,
                    "dominant_hex": hex_color,
                }
            except Exception as e:
                results["tasks"]["dominant_colors"] = {"error": str(e)}

        if "entropy" in tasks:
            try:
                arr = np.array(img_rgb)
                lsb_arr = arr & 1
                lsb_mean = float(np.mean(lsb_arr))
                results["tasks"]["entropy"] = {
                    "lsb_bit_density": round(lsb_mean, 4),
                    "lsb_anomaly": bool(abs(lsb_mean - 0.5) > 0.15),
                }
            except Exception as e:
                results["tasks"]["entropy"] = {"error": str(e)}

        if "ela" in tasks:
            try:
                buffer = io.BytesIO()
                img_rgb.save(buffer, "JPEG", quality=90)
                buffer.seek(0)
                with Image.open(buffer) as re_raw:
                    recompressed = re_raw.convert("RGB")
                diff = np.abs(np.array(img_rgb, dtype=np.int16) - np.array(recompressed, dtype=np.int16))
                recompressed.close()
                max_diff = int(np.max(diff))
                avg_diff = float(np.mean(diff))
                results["tasks"]["ela"] = {
                    "max_divergence": max_diff,
                    "average_divergence": round(avg_diff, 2),
                }
            except Exception as e:
                results["tasks"]["ela"] = {"error": str(e)}

        if "fft_frequency" in tasks:
            try:
                arr = np.array(img_rgb)
                gray = np.dot(arr[..., :3], [0.2989, 0.5870, 0.1140])
                h_crop = min(512, height)
                w_crop = min(512, width)
                sub_gray = gray[:h_crop, :w_crop]
                f_shift = np.fft.fftshift(np.fft.fft2(sub_gray))
                mag = np.abs(f_shift)
                cy, cx = h_crop // 2, w_crop // 2
                r_core = min(cy, cx) // 4
                y_coords, x_coords = np.ogrid[:h_crop, :w_crop]
                dist_from_center = np.sqrt((x_coords - cx) ** 2 + (y_coords - cy) ** 2)
                high_freq_mask = dist_from_center > r_core
                high_freq_mag = mag[high_freq_mask]
                
                p99 = float(np.percentile(high_freq_mag, 99.5)) if len(high_freq_mag) > 0 else 0.0
                mean_hf = float(np.mean(high_freq_mag)) if len(high_freq_mag) > 0 else 1.0
                peak_ratio = round(p99 / max(1e-5, mean_hf), 2)
                
                results["tasks"]["fft_frequency"] = {
                    "fft_peak_ratio": peak_ratio,
                    "high_frequency_mean": round(mean_hf, 2),
                    "synthetic_grid_artifact": bool(peak_ratio > 18.0),
                    "description": "2D Fourier power spectrum analysis for periodic upsampling grid spikes",
                }
            except Exception as e:
                results["tasks"]["fft_frequency"] = {"error": str(e)}

        if "chi_square" in tasks:
            try:
                arr = np.array(img_rgb)
                chi_stats = {}
                for c_idx, c_name in enumerate(["red", "green", "blue"]):
                    channel = arr[..., c_idx].flatten()
                    hist = np.bincount(channel, minlength=256)
                    chi_sum = 0.0
                    dof = 0
                    for k in range(128):
                        observed = hist[2 * k]
                        total_pair = hist[2 * k] + hist[2 * k + 1]
                        expected = total_pair / 2.0
                        if expected > 5:
                            chi_sum += ((observed - expected) ** 2) / expected
                            dof += 1
                    chi_stats[c_name] = {
                        "chi_square_stat": round(float(chi_sum), 2),
                        "degrees_of_freedom": dof,
                        "uniform_lsb_pairing_suspected": bool(dof > 30 and chi_sum < (dof * 0.4)),
                    }
                results["tasks"]["chi_square"] = chi_stats
            except Exception as e:
                results["tasks"]["chi_square"] = {"error": str(e)}

        if "bitplane_slice" in tasks:
            try:
                arr = np.array(img_rgb)
                bitplane_data = {}
                for c_idx, c_name in enumerate(["red", "green", "blue"]):
                    c_planes = {}
                    for p in range(8):
                        bits = (arr[..., c_idx] >> p) & 1
                        mean_b = float(np.mean(bits))
                        if 0 < mean_b < 1:
                            ent = float(-mean_b * np.log2(mean_b) - (1 - mean_b) * np.log2(1 - mean_b))
                        else:
                            ent = 0.0
                        c_planes[f"plane_{p}"] = {
                            "bit_density": round(mean_b, 4),
                            "entropy": round(ent, 4),
                        }
                    bitplane_data[c_name] = c_planes
                results["tasks"]["bitplane_slice"] = bitplane_data
            except Exception as e:
                results["tasks"]["bitplane_slice"] = {"error": str(e)}

        if "pixel_diff" in tasks:
            try:
                compare_path = input_data.get("compare_file_path")
                if compare_path and os.path.exists(compare_path):
                    with Image.open(compare_path) as raw2:
                        img2 = raw2.convert("RGB")
                    try:
                        dimensions_match = img2.size == (width, height)
                        if not dimensions_match:
                            img2 = img2.resize((width, height))
                        arr1 = np.array(img_rgb, dtype=np.int16)
                        arr2 = np.array(img2, dtype=np.int16)
                    finally:
                        img2.close()
                    diff = np.abs(arr1 - arr2)
                    altered_pixels = int(np.sum(np.any(diff > 0, axis=-1)))
                    total_pixels = width * height
                    altered_pct = round((altered_pixels / max(1, total_pixels)) * 100.0, 2)
                    mse = float(np.mean(diff.astype(np.float64) ** 2))
                    max_d = int(np.max(diff))
                    results["tasks"]["pixel_diff"] = {
                        "dimensions_match": dimensions_match,
                        "identical_pixels": bool(altered_pixels == 0 and dimensions_match),
                        "altered_pixels_count": altered_pixels,
                        "altered_pixels_pct": altered_pct,
                        "mean_squared_error": round(mse, 4),
                        "max_channel_diff": max_d,
                        "estimated_ssim": round(max(0.0, 1.0 - (mse / (255.0 ** 2))), 4),
                    }
            except Exception as e:
                results["tasks"]["pixel_diff"] = {"error": str(e)}

        if "ghost" in tasks:
            try:
                from imgint.core.analyzer.ghost import JpegGhostDetector
                results["tasks"]["ghost"] = JpegGhostDetector.analyze(img_rgb)
            except Exception as e:
                results["tasks"]["ghost"] = {"error": str(e)}

        if "cfa" in tasks:
            try:
                from imgint.core.analyzer.cfa import CfaDemosaicAnalyzer
                results["tasks"]["cfa"] = CfaDemosaicAnalyzer.analyze(img_rgb)
            except Exception as e:
                results["tasks"]["cfa"] = {"error": str(e)}

        if "copymove" in tasks:
            try:
                from imgint.core.analyzer.copymove import CopyMoveDetector
                results["tasks"]["copymove"] = CopyMoveDetector.analyze(img_rgb)
            except Exception as e:
                results["tasks"]["copymove"] = {"error": str(e)}

        if "crop" in tasks:
            try:
                x = int(input_data.get("x", 0))
                y = int(input_data.get("y", 0))
                w = int(input_data.get("width", 100))
                h = int(input_data.get("height", 100))
                crop_out = input_data.get("crop_out_path")

                if w <= 0 or h <= 0 or x < 0 or y < 0 or x >= width or y >= height:
                    raise ValueError(f"Invalid crop bounds ({x}, {y}, {w}x{h}) for image ({width}x{height})")

                box_x1 = x
                box_y1 = y
                box_x2 = min(width, x + w)
                box_y2 = min(height, y + h)

                cropped_img = img_rgb.crop((box_x1, box_y1, box_x2, box_y2))
                try:
                    if crop_out:
                        raw_crop_str = str(crop_out)
                        cand_p = Path(raw_crop_str)
                        if ".." in cand_p.parts:
                            raise ValueError("Path traversal sequence '..' is not permitted in crop_out_path")
                        allowed_base = input_data.get("allowed_out_dir") or input_data.get("allowed_output_dir")
                        if allowed_base:
                            allowed_root = Path(str(allowed_base)).resolve()
                        elif file_path:
                            allowed_root = Path(str(file_path)).resolve().parent
                        else:
                            allowed_root = Path.cwd().resolve()

                        if cand_p.is_symlink() or (hasattr(cand_p, "is_junction") and cand_p.is_junction()):
                            raise ValueError("Symlink or junction target is not permitted in crop_out_path")
                        if cand_p.parent.is_symlink() or (hasattr(cand_p.parent, "is_junction") and cand_p.parent.is_junction()):
                            raise ValueError("Symlink or junction parent directory is not permitted in crop_out_path")

                        check_dir = cand_p.parent
                        while check_dir != check_dir.parent:
                            try:
                                if check_dir.resolve() == allowed_root:
                                    break
                            except OSError:
                                break
                            if check_dir.is_symlink() or (hasattr(check_dir, "is_junction") and check_dir.is_junction()):
                                raise ValueError("Symlink or junction parent directory is not permitted in crop_out_path")
                            check_dir = check_dir.parent

                        out_p = cand_p.resolve()
                        if not out_p.is_relative_to(allowed_root):
                            raise ValueError("crop_out_path escapes allowed output directory")
                        if out_p.suffix.lower() not in (".png", ".jpg", ".jpeg", ".webp", ".bmp"):
                            raise ValueError(f"Unsupported crop output extension: {out_p.suffix}")
                        out_p.parent.mkdir(parents=True, exist_ok=True)
                        cropped_img.save(out_p)
                finally:
                    cropped_img.close()

                results["tasks"]["crop"] = {
                    "x": x,
                    "y": y,
                    "width": box_x2 - box_x1,
                    "height": box_y2 - box_y1,
                    "box": [box_x1, box_y1, box_x2, box_y2],
                    "output_path": crop_out,
                }
            except Exception as e:
                results["tasks"]["crop"] = {"error": str(e)}

        if "pixel_at_xy" in tasks:
            try:
                px = int(input_data.get("x", 0))
                py = int(input_data.get("y", 0))
                if 0 <= px < width and 0 <= py < height:
                    pix = img_rgb.getpixel((px, py))
                    r, g, b = pix[:3]
                    results["tasks"]["pixel_at_xy"] = {
                        "x": px,
                        "y": py,
                        "rgb": [r, g, b],
                        "hex": f"#{r:02X}{g:02X}{b:02X}",
                    }
                else:
                    results["tasks"]["pixel_at_xy"] = {
                        "x": px,
                        "y": py,
                        "error": f"Coordinates ({px}, {py}) out of bounds ({width}x{height})",
                    }
            except Exception as e:
                results["tasks"]["pixel_at_xy"] = {"error": str(e)}

    except Exception as e:
        return {"success": False, "error": str(e)}
    finally:
        if img is not None:
            img.close()
        if 'img_rgb' in locals() and hasattr(img_rgb, 'close'):
            img_rgb.close()

    return results


def main() -> None:
    try:
        raw_in = sys.stdin.read()
        if not raw_in:
            print(json.dumps({"success": False, "error": "Empty stdin"}))
            return
        input_data = json.loads(raw_in)
        output = process_decode_tasks(input_data)
        print(json.dumps(output, default=str))
    except Exception as e:
        print(json.dumps({"success": False, "error": str(e)}, default=str))


if __name__ == "__main__":
    main()
