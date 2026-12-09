"""Authenticity and Integrity Verdict Evaluator for matazero."""

from __future__ import annotations
from dataclasses import dataclass, asdict, field
from typing import Any, Dict, List, Optional
from imgint.core.model.record import AnalysisRecord



TRAILING_DATA_PENALTY = 0.35
TIMELINE_INVERSION_PENALTY = 0.20
LSB_ENTROPY_PENALTY = 0.15

HARDWARE_MATCH_BONUS = 0.25
C2PA_SIGNED_BONUS = 0.20
GPS_FIX_BONUS = 0.10

AI_GENERATOR_SCORE = 0.10
AI_FFT_SCORE_CEILING = 0.20
EDITING_SUITE_SCORE = 0.40
SOCIAL_MEDIA_SCORE = 0.50
AUTHENTIC_MINIMUM_SCORE = 0.90

BASE_SCORE = 0.50


CAMERA_HARDWARE_KEYWORDS = (
    "iPhone", "Galaxy", "Pixel", "Canon", "Nikon", "Sony", "Fujifilm",
    "Xiaomi", "Redmi", "OnePlus", "Oppo", "Huawei", "GoPro", "DJI",
    "Panasonic", "Olympus", "Ricoh", "Leica", "Hasselblad",
    "Ring", "Nest", "Vivo", "Motorola", "Nothing",
)

AI_GENERATOR_KEYWORDS = (
    "Midjourney", "Stable Diffusion", "DALL-E", "DALL·E", "Firefly",
    "Imagen", "Flux", "AI Generator", "ai_generator",
)

EDITING_SOFTWARE_KEYWORDS = (
    "Photoshop", "Lightroom", "Capture One",
    "Affinity Photo", "DxO", "Luminar",
)

CODEC_LIBRARY_KEYWORDS = (
    "GIMP", "MozJPEG", "IJG", "libjpeg", "Pillow", "ImageMagick",
    "codec_library",
)

SOCIAL_MEDIA_KEYWORDS = (
    "WhatsApp", "Telegram", "Twitter", "Discord",
    "Instagram", "Signal", "Facebook", "Snapchat", "TikTok",
    "LinkedIn", "social_media",
)


@dataclass
class AuthenticityVerdict:
    is_authentic: Optional[bool]
    verdict_label: str
    confidence_score: float
    risk_level: str
    integrity_flags: Dict[str, bool]
    supporting_reasons: List[str]
    forensic_caveats: List[str]
    corroborating_signals: List[str] = field(default_factory=list)
    contradicting_signals: List[str] = field(default_factory=list)
    inconclusive_signals: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["rating"] = self.verdict_label
        d["confidence"] = self.confidence_score
        return d



class AuthenticityEvaluator:
    """Computes an evidence-grounded boolean authenticity verdict and integrity rating."""

    @classmethod
    def evaluate(cls, record: AnalysisRecord) -> AuthenticityVerdict:
        reasons: List[str] = []
        caveats: List[str] = []
        corroborating: List[str] = []
        contradicting: List[str] = []
        inconclusive: List[str] = []

        flags: Dict[str, bool] = {
            "container_intact": True,
            "metadata_present": bool(record.fields),
            "timeline_consistent": True,
            "hardware_encoder_match": False,
            "editing_software_detected": False,
            "ai_generation_detected": False,
            "steganography_suspected": False,
            "trailing_payload_detected": False,
            "c2pa_signed": False,
            "c2pa_present_unverified": False,
            "is_encrypted": False,
            "copymove_detected": False,
            "splicing_suspected": False,
            "cfa_inconsistency": False,
            "tier5_anomaly": False,
        }

        score = BASE_SCORE
        is_authentic: Optional[bool] = None
        risk_level = "LOW"

        trailing_data_f = next((f for f in record.findings if f.name == "trailing_data_detected"), None)
        has_trailing = trailing_data_f is not None or any(u.name == "TRAILING_DATA" for u in record.structural_units)
        if has_trailing:
            flags["container_intact"] = False
            flags["trailing_payload_detected"] = True
            reasons.append("Container has trailing data or embedded payload past the file termination marker (EOI/IEND).")
            contradicting.append("Trailing payload or unparsed data detected past file termination marker (EOI/IEND).")
            risk_level = "HIGH"
            score -= TRAILING_DATA_PENALTY
        else:
            corroborating.append("File container terminates cleanly at expected end-of-image marker.")

        timeline_f = next((f for f in record.findings if f.name == "indicator_timeline_inversion"), None)
        if timeline_f:
            flags["timeline_consistent"] = False
            reasons.append("ModifyDate chronologically precedes DateTimeOriginal (timeline contradiction).")
            contradicting.append("ModifyDate chronologically precedes DateTimeOriginal (timeline contradiction).")
            risk_level = "MEDIUM" if risk_level != "HIGH" else "HIGH"
            score -= TIMELINE_INVERSION_PENALTY
        elif any(f.name in ("datetime_original", "create_date", "modify_date") for f in record.findings):
            corroborating.append("Embedded temporal timestamps are chronologically consistent.")

        lsb_f = next((f for f in record.findings if f.name == "lsb_entropy_screening"), None)
        if lsb_f and isinstance(lsb_f.value, dict):
            is_anomaly = lsb_f.value.get("lsb_anomaly", False) or "High Density" in str(lsb_f.value.get("Anomaly Status", ""))
            if is_anomaly:
                flags["steganography_suspected"] = True
                reasons.append("High LSB entropy density detected (potential steganographic carrier or dense texture).")
                contradicting.append("High LSB entropy density detected (potential steganographic carrier or dense texture).")
                score -= LSB_ENTROPY_PENALTY
            else:
                corroborating.append("LSB bitplane entropy matches natural image baseline.")

        fft_f = next((f for f in record.findings if f.name == "fft_synthetic_artifact_screening"), None)
        if fft_f and isinstance(fft_f.value, dict) and fft_f.value.get("synthetic_grid_artifact"):
            flags["ai_generation_detected"] = True
            reasons.append(f"2D FFT power spectrum detected periodic checkerboard grid artifacts (Peak ratio: {fft_f.value.get('fft_peak_ratio')}).")
            contradicting.append(f"2D FFT power spectrum detected periodic checkerboard grid artifacts (Peak ratio: {fft_f.value.get('fft_peak_ratio')}).")
            score = min(score, AI_FFT_SCORE_CEILING)
            risk_level = "HIGH"

        enc_f = next((f for f in record.findings if f.name == "encrypted_or_scrambled_image"), None)
        if enc_f and isinstance(enc_f.value, dict) and enc_f.value.get("is_encrypted"):
            flags["is_encrypted"] = True
            reasons.append("Image raster is mathematically scrambled or encrypted (uniform pseudo-random noise).")
            contradicting.append("Image raster contains encrypted data; visual evidence obscured until decrypted.")
            risk_level = "HIGH"

        attr_f = next((f for f in record.findings if f.name == "encoder_attribution"), None)
        if attr_f and isinstance(attr_f.value, dict):
            model = attr_f.value.get("device_model") or attr_f.value.get("Device Model", "")
            category = attr_f.value.get("category", "")
            sim = attr_f.value.get("similarity_score") or attr_f.value.get("Similarity Score", 0.0)
            is_ambiguous = attr_f.value.get("ambiguous", False)

            model_low = str(model or "").lower()
            if is_ambiguous:
                collision_categories = attr_f.value.get("collision_categories", [])
                if "ai_generator" in collision_categories:
                    msg = (
                        f"Encoder fingerprint is ambiguous between categories: {', '.join(collision_categories)}. "
                        "AI generator is a candidate — flagging as potential synthetic."
                    )
                    reasons.append(msg)
                    contradicting.append(msg)
                    flags["ai_generation_detected"] = True
                    risk_level = "HIGH"
                    score = min(score, 0.3)
                else:
                    msg = f"Encoder fingerprint is ambiguous across categories: {', '.join(collision_categories)}."
                    reasons.append(msg)
                    inconclusive.append(msg)
                    caveats.append("Multiple encoder sources match with similar confidence; definitive attribution requires additional signals.")

            elif any(k.lower() in model_low for k in AI_GENERATOR_KEYWORDS) or category == "ai_generator":
                flags["ai_generation_detected"] = True
                reasons.append(f"Quantization & structure match Generative AI pipeline ({model}).")
                contradicting.append(f"Quantization profile matches Generative AI synthesis model ({model}).")
                score = min(score, AI_GENERATOR_SCORE)
                risk_level = "HIGH"
                is_authentic = False

            elif any(k.lower() in model_low for k in EDITING_SOFTWARE_KEYWORDS) or category == "editing_software":
                flags["editing_software_detected"] = True
                reasons.append(f"Quantization tables match post-processing editing suite ({model}).")
                contradicting.append(f"Quantization tables match desktop image editing software ({model}).")
                score = min(score, EDITING_SUITE_SCORE)
                risk_level = "MEDIUM" if risk_level != "HIGH" else "HIGH"
                is_authentic = False

            elif any(k.lower() in model_low for k in CODEC_LIBRARY_KEYWORDS) or category == "codec_library":
                reasons.append(f"Quantization tables match generic codec library ({model}).")
                inconclusive.append(f"Quantization tables match generic codec library ({model}) common across native and altered files.")
                score = min(score, SOCIAL_MEDIA_SCORE)
                caveats.append("Codec libraries (IJG, MozJPEG, GIMP) are used by many applications; attribution to a specific tool is not possible from DQT alone.")

            elif any(k.lower() in model_low for k in CAMERA_HARDWARE_KEYWORDS) or category == "camera_hardware":
                flags["hardware_encoder_match"] = True
                reasons.append(f"Quantization profile matches native camera hardware ISP ({model}).")
                corroborating.append(f"Quantization profile matches native camera hardware ISP ({model}).")
                score += HARDWARE_MATCH_BONUS

            elif any(k.lower() in model_low for k in SOCIAL_MEDIA_KEYWORDS) or category == "social_media":
                reasons.append(f"Quantization matches social media / messaging re-encoder ({model}).")
                inconclusive.append(f"Quantization matches social media / messaging re-encoder ({model}); camera tables superseded by platform transcoding.")
                score = min(score, SOCIAL_MEDIA_SCORE)

        if not flags["editing_software_detected"]:
            for fld in record.fields:
                fname_low = fld.name.lower()
                if fname_low.endswith("software") or fname_low.endswith("creatortool") or fname_low.endswith("processingsoftware"):
                    fval_low = str(fld.value or "").lower()
                    matched_ed = next((k for k in EDITING_SOFTWARE_KEYWORDS if k.lower() in fval_low), None)
                    if matched_ed:
                        flags["editing_software_detected"] = True
                        reasons.append(f"Metadata tag ({fld.name}) references image editing software ({matched_ed}).")
                        contradicting.append(f"Metadata tag ({fld.name}) indicates post-processing with {matched_ed}.")
                        score = min(score, EDITING_SUITE_SCORE)
                        risk_level = "MEDIUM" if risk_level != "HIGH" else "HIGH"
                        break

        c2pa_f = next((f for f in record.findings if f.name == "c2pa_manifest_presence"), None)
        if c2pa_f and isinstance(c2pa_f.value, dict) and c2pa_f.value.get("present"):
            gen = c2pa_f.value.get("claim_generator", "Unknown")
            actions = c2pa_f.value.get("actions_history", [])
            if c2pa_f.value.get("signature_verified") is True:
                flags["c2pa_signed"] = True
                reasons.append(f"C2PA authenticity manifest present and cryptographically verified (Claim Generator: {gen}, Actions: {len(actions)}).")
                corroborating.append(f"C2PA authenticity manifest present and verified (Claim Generator: {gen}, Actions: {len(actions)}).")
                score += C2PA_SIGNED_BONUS
            else:
                flags["c2pa_present_unverified"] = True
                msg = f"C2PA manifest bytes present (Claim Generator: {gen}, Actions: {len(actions)}), but cryptographic signature is unverified."
                reasons.append(msg)
                inconclusive.append(msg)
                caveats.append("Unverified C2PA/JUMBF manifest presence grants no authenticity bonus; COSE/X.509 signature validation is required.")

        gps_f = next((f for f in record.findings if f.name in ("gps_coordinates_claimed", "gps_location_fix")), None)
        gps_uninitialized = next((f for f in record.findings if f.name == "gps_fix_uninitialized"), None)
        gps_confidence_f = next((f for f in record.findings if f.name == "gps_location_confidence"), None)

        if gps_f and not gps_uninitialized:
            confidence_level = None
            if gps_confidence_f and isinstance(gps_confidence_f.value, dict):
                confidence_level = gps_confidence_f.value.get("level")

            if confidence_level in ("REJECTED", "LOW"):
                caveats.append(
                    f"GPS coordinates present but location confidence is {confidence_level}. "
                    "No authenticity bonus awarded."
                )
                inconclusive.append(f"GPS coordinates present with {confidence_level} confidence.")
            else:
                reasons.append("GPS geolocation fix embedded in container metadata.")
                corroborating.append("Valid GPS geolocation fix embedded in container metadata.")
                score += GPS_FIX_BONUS
        elif gps_uninitialized:
            caveats.append(
                "GPS metadata present but coordinates are uninitialized/invalid "
                "(Null Island or out-of-bounds). Not used for authenticity assessment."
            )
            inconclusive.append("GPS metadata present but coordinates are uninitialized/zeroed (Null Island).")
        elif not flags["metadata_present"]:
            inconclusive.append("Embedded container metadata absent (standard consequence of privacy stripping or platform transcoding).")

        copymove_f = next((f for f in record.findings if f.name == "copymove_cloning_analysis"), None)
        if copymove_f and isinstance(copymove_f.value, dict) and copymove_f.value.get("copy_move_detected"):
            flags["copymove_detected"] = True
            reasons.append("Copy-move block cloning clusters detected inside pixel raster.")
            contradicting.append("Copy-move block cloning clusters detected inside pixel raster.")
            risk_level = "HIGH"
            score = min(score, 0.35)

        ghost_f = next((f for f in record.findings if f.name == "jpeg_ghost_splicing_analysis"), None)
        if ghost_f and isinstance(ghost_f.value, dict) and ghost_f.value.get("spliced_ghost_detected"):
            flags["splicing_suspected"] = True
            reasons.append("JPEG ghost analysis indicates multi-quality compression variance (possible splice).")
            contradicting.append("JPEG ghost analysis indicates localized multi-quality compression variance.")
            risk_level = "HIGH"
            score = min(score, 0.40)

        cfa_f = next((f for f in record.findings if f.name == "cfa_bayer_demosaicing_analysis"), None)
        if cfa_f and isinstance(cfa_f.value, dict):
            if cfa_f.value.get("is_hardware_sensor_consistent") is True:
                corroborating.append("CFA Bayer demosaicing periodicity is consistent with a physical camera sensor.")
            elif cfa_f.value.get("synthetic_raster_marker") is True and cfa_f.value.get("cfa_pattern_detected") != "UNKNOWN_TOO_SMALL":
                flags["cfa_inconsistency"] = True
                msg = f"CFA Bayer demosaicing periodicity absent or inconsistent ({cfa_f.value.get('cfa_pattern_detected', 'NON_BAYER')})."
                reasons.append(msg)
                if flags["hardware_encoder_match"]:
                    contradicting.append("Camera hardware encoder claimed, but pixel raster lacks expected CFA Bayer sensor periodicity.")
                    score = min(score, 0.55)
                else:
                    inconclusive.append(msg)

        tz_f = next((f for f in record.findings if f.name == "timezone_longitude_inconsistency"), None)
        if tz_f:
            flags["timeline_consistent"] = False
            flags["tier5_anomaly"] = True
            reasons.append("Claimed EXIF timezone offset disagrees with GPS coordinate IANA timezone.")
            contradicting.append("EXIF timezone offset conflicts with GPS coordinate geographic timezone.")
            risk_level = "MEDIUM" if risk_level != "HIGH" else "HIGH"
            score -= TIMELINE_INVERSION_PENALTY

        temp_div_f = next((f for f in record.findings if f.name == "temporal_crosscheck_divergence"), None)
        if temp_div_f:
            flags["timeline_consistent"] = False
            flags["tier5_anomaly"] = True
            reasons.append("EXIF DateTimeOriginal date disagrees with GPS satellite datestamp.")
            contradicting.append("EXIF DateTimeOriginal date diverges from GPSDateStamp.")
            risk_level = "MEDIUM" if risk_level != "HIGH" else "HIGH"
            score -= TIMELINE_INVERSION_PENALTY

        mtime_f = next((f for f in record.findings if f.name == "filesystem_mtime_precedes_capture"), None)
        if mtime_f:
            flags["timeline_consistent"] = False
            flags["tier5_anomaly"] = True
            reasons.append("Filesystem modification timestamp precedes claimed EXIF capture time.")
            contradicting.append("Filesystem mtime precedes claimed EXIF capture timestamp by a non-timezone-aligned interval.")
            risk_level = "MEDIUM" if risk_level != "HIGH" else "HIGH"
            score -= 0.15

        score = max(0.0, min(1.0, score))

        if flags.get("is_encrypted"):
            is_authentic = None
            verdict_label = "ENCRYPTED_OR_SCRAMBLED_CARRIER"
            risk_level = "HIGH"
            caveats.append("Image raster is scrambled or encrypted; run 'matazero decrypt <file>' to reveal contents.")
        elif flags["trailing_payload_detected"]:
            is_authentic = False
            verdict_label = "TAMPERED_TRAILING_PAYLOAD"
            risk_level = "CRITICAL"
        elif flags.get("copymove_detected") or flags.get("splicing_suspected"):
            is_authentic = False
            verdict_label = "MANIPULATION_SPLICING_SUSPECTED"
            risk_level = "HIGH"
        elif flags["ai_generation_detected"]:
            is_authentic = False
            verdict_label = "AI_SYNTHETIC_GENERATION"
            risk_level = "HIGH"
        elif flags["editing_software_detected"]:
            is_authentic = False
            verdict_label = "MODIFIED_EDITING_SOFTWARE"
            risk_level = "HIGH" if risk_level == "HIGH" else "MEDIUM"
        elif flags["steganography_suspected"]:
            is_authentic = False
            verdict_label = "SUSPECTED_STEGANOGRAPHY_ANOMALY"
            risk_level = "HIGH" if risk_level == "HIGH" else "MEDIUM"
        elif not flags["timeline_consistent"] or flags["tier5_anomaly"]:
            is_authentic = False
            verdict_label = "MODIFIED_METADATA_INCONSISTENT"
            risk_level = "HIGH" if risk_level == "HIGH" else "MEDIUM"
        elif (
            flags["hardware_encoder_match"]
            and flags["timeline_consistent"]
            and flags["container_intact"]
            and flags["metadata_present"]
            and not flags["editing_software_detected"]
            and not flags["steganography_suspected"]
            and not flags["copymove_detected"]
            and not flags["splicing_suspected"]
            and not flags["cfa_inconsistency"]
            and not flags["tier5_anomaly"]
            and not contradicting
        ):
            is_authentic = True
            verdict_label = "AUTHENTIC_CAMERA_CAPTURE"
            risk_level = "LOW"
            score = max(score, AUTHENTIC_MINIMUM_SCORE)
        elif not flags["metadata_present"] and not flags["hardware_encoder_match"]:
            is_authentic = None
            verdict_label = "UNVERIFIED_METADATA_STRIPPED"
            risk_level = "MEDIUM"
            caveats.append("Metadata was stripped (standard for social media / messaging platforms); authenticity cannot be mathematically proven.")
        else:
            is_authentic = None
            verdict_label = "INCONCLUSIVE_SIGNALS"

        caveats.append("Authenticity verdicts are derived from structural, cryptographic, and heuristic signals.")
        caveats.append("Absence of metadata does not indicate malicious intent as platforms routinely transcode images.")

        return AuthenticityVerdict(
            is_authentic=is_authentic,
            verdict_label=verdict_label,
            confidence_score=round(score, 2),
            risk_level=risk_level,
            integrity_flags=flags,
            supporting_reasons=reasons,
            forensic_caveats=caveats,
            corroborating_signals=corroborating,
            contradicting_signals=contradicting,
            inconclusive_signals=inconclusive,
        )
