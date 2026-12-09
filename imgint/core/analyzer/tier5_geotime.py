"""Tier 5 Geospatial and Temporal Consistency Analyzer per SRD FR-6.1 - FR-6.8 and GR-4.4.

Enhanced with 6-point false-positive elimination:
  1. Coordinate Sanitization & Null Island Detection
  2. Distance-Capped & Hierarchical Reverse Geocoding
  3. Timezone-Aware Solar Chronolocation
  4. IANA Polygon-Based Timezone Consistency (replaces lon / 15.0 heuristic)
  5. Filesystem mtime Tolerance for Timezone Shifts
  6. Structured Location Confidence Scoring
"""

from __future__ import annotations
import json
import math
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from imgint.core.analyzer.base import Analyzer, AnalysisContext
from imgint.core.model.finding import Finding, Confidence, Provenance
from imgint.core.model.record import Diagnostic
from imgint.core.geo.locator import GeoLocator
from imgint.core.geo.optical import OpticalRayCaster


class GeoTimeAnalyzer(Analyzer):
    """Parses GPS coordinates, performs offline reverse geocoding, solar chronolocation, and temporal consistency cross-checks."""

    @property
    def id(self) -> str:
        return "tier5_geotime"

    @property
    def tier(self) -> int:
        return 5

    @property
    def requires_decode(self) -> bool:
        return False

    def analyze(self, ctx: AnalysisContext) -> Tuple[List[Finding], List[Diagnostic]]:
        findings: List[Finding] = []
        diagnostics: List[Diagnostic] = []

        lat_field = ctx.get_field("GPSInfo:GPSLatitude") or ctx.get_field("GPSLatitude")
        lat_ref_field = ctx.get_field("GPSInfo:GPSLatitudeRef") or ctx.get_field("GPSLatitudeRef")
        lon_field = ctx.get_field("GPSInfo:GPSLongitude") or ctx.get_field("GPSLongitude")
        lon_ref_field = ctx.get_field("GPSInfo:GPSLongitudeRef") or ctx.get_field("GPSLongitudeRef")

        lat_raw = lat_field.value if lat_field else None
        lat_ref = str(lat_ref_field.value).strip().upper() if lat_ref_field and lat_ref_field.value else "N"
        if lat_ref not in ("N", "S"):
            lat_ref = "N"

        lon_raw = lon_field.value if lon_field else None
        lon_ref = str(lon_ref_field.value).strip().upper() if lon_ref_field and lon_ref_field.value else "E"
        if lon_ref not in ("E", "W"):
            lon_ref = "E"

        alt_raw = ctx.get_field_value("GPSInfo:GPSAltitude") or ctx.get_field_value("GPSAltitude")
        alt_ref = ctx.get_field_value("GPSInfo:GPSAltitudeRef") or ctx.get_field_value("GPSAltitudeRef")
        dop_raw = ctx.get_field_value("GPSInfo:GPSDOP") or ctx.get_field_value("GPSDOP")
        gps_date = ctx.get_field_value("GPSInfo:GPSDateStamp") or ctx.get_field_value("GPSDateStamp")
        gps_time = ctx.get_field_value("GPSInfo:GPSTimeStamp") or ctx.get_field_value("GPSTimeStamp")
        gps_satellites = ctx.get_field_value("GPSInfo:GPSSatellites") or ctx.get_field_value("GPSSatellites")
        gps_status = ctx.get_field_value("GPSInfo:GPSStatus") or ctx.get_field_value("GPSStatus")
        gps_measure_mode = ctx.get_field_value("GPSInfo:GPSMeasureMode") or ctx.get_field_value("GPSMeasureMode")
        gps_diff = ctx.get_field_value("GPSInfo:GPSDifferential") or ctx.get_field_value("GPSDifferential")
        gps_img_dir = ctx.get_field_value("GPSInfo:GPSImgDirection") or ctx.get_field_value("GPSImgDirection")
        raw_dir_ref = ctx.get_field_value("GPSInfo:GPSImgDirectionRef") or ctx.get_field_value("GPSImgDirectionRef")
        gps_img_dir_ref = str(raw_dir_ref).strip().upper() if raw_dir_ref is not None else "T"
        if gps_img_dir_ref not in {"T", "M"}:
            gps_img_dir_ref = "T"
        focal_len_raw = ctx.get_field_value("FocalLength")
        focal_len_35_raw = ctx.get_field_value("FocalLengthIn35mmFilm")
        date_orig = ctx.get_field_value("DateTimeOriginal") or ctx.get_field_value("DateTime")
        offset_time = ctx.get_field_value("OffsetTimeOriginal") or ctx.get_field_value("OffsetTime")

        lat_dec: Optional[float] = None
        lon_dec: Optional[float] = None

        if lat_raw is not None and lon_raw is not None:
            try:
                lat_dec = self._convert_dms_to_decimal(lat_raw, lat_ref)
                lon_dec = self._convert_dms_to_decimal(lon_raw, lon_ref)
            except Exception as e:
                diagnostics.append(Diagnostic(level="warning", message=f"GPS coordinate conversion failed: {e}", source="geotime_analyzer"))

        coords_valid = False
        if lat_dec is not None and lon_dec is not None:
            coord_validation = GeoLocator.validate_coordinates(lat_dec, lon_dec)

            if not coord_validation["is_valid"]:
                lat_field = ctx.get_field("GPSLatitude")
                lon_field = ctx.get_field("GPSLongitude")

                findings.append(
                    Finding(
                        name="gps_fix_uninitialized",
                        value={
                            "latitude": round(lat_dec, 6),
                            "longitude": round(lon_dec, 6),
                            "validation_status": coord_validation["status"],
                            "validation_reason": coord_validation["reason"],
                        },
                        tier=5,
                        extractor="geotime_analyzer",
                        confidence=Confidence.INDICATIVE,
                        caveat=(
                            f"GPS coordinates failed validation: {coord_validation['reason']} "
                            "No reverse geocoding, solar chronolocation, or authenticity bonus will be applied. "
                            "This is NOT evidence of tampering — it commonly results from failed satellite locks, "
                            "privacy-stripping tools, or uninitialized device GPS modules (FR-6.8)."
                        ),
                        provenance=Provenance(
                            source_layer="analyzer",
                            extractor="geotime_analyzer",
                            offset=lat_field.value_offset if lat_field else None,
                            length=((lat_field.length or 0) if lat_field else 0) + ((lon_field.length or 0) if lon_field else 0),
                            standard="EXIF",
                        ),
                    )
                )
                diagnostics.append(
                    Diagnostic(
                        level="info",
                        message=f"GPS coordinates rejected ({coord_validation['status']}): {coord_validation['reason']}",
                        source="geotime_analyzer",
                    )
                )
                lat_dec = None
                lon_dec = None
            else:
                coords_valid = True

        if coords_valid and lat_dec is not None and lon_dec is not None:
            lat_field = ctx.get_field("GPSLatitude")
            lon_field = ctx.get_field("GPSLongitude")
            y_loc = {
                "tag_offset": lat_field.offset if lat_field else None,
                "value_offset": lat_field.value_offset if lat_field else None,
                "length": lat_field.length if lat_field else None,
            }
            x_loc = {
                "tag_offset": lon_field.offset if lon_field else None,
                "value_offset": lon_field.value_offset if lon_field else None,
                "length": lon_field.length if lon_field else None,
            }

            findings.append(
                Finding(
                    name="gps_coordinates_claimed",
                    value={
                        "latitude": round(lat_dec, 6),
                        "longitude": round(lon_dec, 6),
                        "latitude_ref": lat_ref,
                        "longitude_ref": lon_ref,
                        "y": round(lat_dec, 6),
                        "x": round(lon_dec, 6),
                        "y_value_location": y_loc,
                        "x_value_location": x_loc,
                    },
                    tier=5,
                    extractor="geotime_analyzer",
                    confidence=Confidence.DERIVED,
                    caveat=(
                        "GPS coordinates reflect data recorded in image metadata by the device. "
                        "They can be manually edited, injected, or altered by third-party tools (FR-6.8)."
                    ),
                    provenance=Provenance(
                        source_layer="analyzer",
                        extractor="geotime_analyzer",
                        offset=lat_field.value_offset if lat_field else None,
                        length=((lat_field.length or 0) if lat_field else 0) + ((lon_field.length or 0) if lon_field else 0),
                        standard="EXIF",
                    ),
                )
            )

            offline_place = GeoLocator.reverse_geocode_offline(lat_dec, lon_dec, max_distance_km=150.0)
            if offline_place:
                is_approx = offline_place.get("is_approximate", False)
                findings.append(
                    Finding(
                        name="offline_reverse_geocode",
                        value=offline_place,
                        tier=5,
                        extractor="offline_geocoder",
                        confidence=Confidence.DERIVED,
                        caveat=(
                            "Reverse geocoding performed using bundled offline GeoNames index (GR-4.4). "
                            + (
                                f"Result is APPROXIMATE: nearest indexed city is {offline_place.get('approx_distance_km', '?')}km away. "
                                "Country attribution may still be valid but city-level precision is low."
                                if is_approx
                                else "Represents closest administrative center."
                            )
                        ),
                        provenance=Provenance(source_layer="analyzer", extractor="offline_geocoder"),
                    )
                )

            facility_ctx = GeoLocator.get_facility_context(lat_dec, lon_dec, airport_max_km=50.0, port_max_km=30.0)
            if facility_ctx.get("has_facility_proximity"):
                findings.append(
                    Finding(
                        name="facility_proximity_context",
                        value=facility_ctx,
                        tier=5,
                        extractor="natural_earth_spatial",
                        confidence=Confidence.DERIVED,
                        caveat="Proximity to international/domestic airports or maritime seaports from Natural Earth spatial database.",
                        provenance=Provenance(source_layer="analyzer", extractor="natural_earth_spatial"),
                    )
                )


        if alt_raw is not None:
            alt_m = self._convert_rational_to_float(alt_raw)
            if alt_m is not None:
                if alt_ref in (1, "1", b"\x01"):
                    alt_m = -abs(alt_m)
                findings.append(
                    Finding(
                        name="gps_altitude_claimed",
                        value={"altitude_meters": round(alt_m, 2)},
                        tier=5,
                        extractor="geotime_analyzer",
                        confidence=Confidence.DERIVED,
                        caveat="Altitude claim from device barometric/GPS sensor; precision varies widely.",
                        provenance=Provenance(source_layer="analyzer", extractor="geotime_analyzer"),
                    )
                )

        dop_value: Optional[float] = None
        if dop_raw is not None:
            try:
                dop_value = self._convert_rational_to_float(dop_raw)
            except Exception:
                pass

        if coords_valid and lat_dec is not None and lon_dec is not None:
            parsed_gps_diff: Optional[int] = None
            if gps_diff is not None:
                try:
                    parsed_gps_diff = int(gps_diff)
                except (ValueError, TypeError):
                    parsed_gps_diff = None
            telemetry: Dict[str, Any] = {
                "has_satellite_data": bool(gps_satellites),
                "satellites": str(gps_satellites) if gps_satellites else None,
                "status": str(gps_status) if gps_status else None,
                "measure_mode": str(gps_measure_mode) if gps_measure_mode else None,
                "differential": parsed_gps_diff,
                "has_altitude": alt_raw is not None,
                "has_timestamp": bool(gps_date and gps_time),
                "dop": dop_value,
            }
            integrity_score = 0.5
            signals: List[str] = []

            if gps_status in ("A", b"A", "Active"):
                integrity_score += 0.15
                signals.append("Active GNSS hardware fix confirmed (GPSStatus=A)")
            if gps_measure_mode in ("3", 3, b"3"):
                integrity_score += 0.15
                signals.append("3-Dimensional satellite triangulation lock (GPSMeasureMode=3)")
            if gps_satellites:
                integrity_score += 0.1
                signals.append(f"Satellite constellation telemetry present ({gps_satellites})")
            if dop_value and 0.5 <= dop_value <= 8.0:
                integrity_score += 0.1
                signals.append(f"Realistic dilution of precision recorded (DOP={dop_value})")

            telemetry["hardware_integrity_score"] = round(min(1.0, integrity_score), 2)
            telemetry["signals"] = signals
            telemetry["is_hardware_gnss_probable"] = integrity_score >= 0.75

            findings.append(
                Finding(
                    name="gps_sensor_telemetry_integrity",
                    value=telemetry,
                    tier=5,
                    extractor="geotime_analyzer",
                    confidence=Confidence.DERIVED,
                    caveat="Evaluation of GNSS receiver hardware telemetry to distinguish genuine chipsets from injected metadata.",
                    provenance=Provenance(source_layer="analyzer", extractor="geotime_analyzer"),
                )
            )


        dt_capture = self._parse_datetime(date_orig)
        dt_capture_utc: Optional[datetime] = None
        if dt_capture is not None:
            if dt_capture.tzinfo is not None:
                dt_capture_utc = dt_capture.astimezone(timezone.utc)
            elif offset_time:
                parsed_tz = self._parse_tz_offset(str(offset_time))
                if parsed_tz is not None:
                    dt_capture_utc = dt_capture.replace(tzinfo=parsed_tz).astimezone(timezone.utc)

        if coords_valid and lat_dec is not None and lon_dec is not None and dt_capture is not None:
            resolved_from_geo = GeoLocator.resolve_capture_utc(
                str(date_orig), lat_dec, lon_dec, offset_str=offset_time
            )
            if resolved_from_geo is not None:
                dt_capture_utc = resolved_from_geo

            solar_dt = dt_capture_utc or (
                dt_capture.astimezone(timezone.utc) if dt_capture.tzinfo else dt_capture.replace(tzinfo=timezone.utc)
            )
            solar_pos = GeoLocator.compute_solar_chronolocation(
                lat_dec, lon_dec, solar_dt
            )
            if solar_pos:
                utc_method = "explicit_offset" if offset_time else "iana_timezone_inference"
                solar_pos["utc_resolution_method"] = utc_method

                findings.append(
                    Finding(
                        name="solar_position_expected",
                        value=solar_pos,
                        tier=5,
                        extractor="solar_calculator",
                        confidence=Confidence.DERIVED,
                        caveat=(
                            "Expected solar azimuth and elevation computed using NOAA/Astral algorithms from claimed GPS and timestamp. "
                            f"UTC resolution method: {utc_method}. "
                            + (
                                "Capture time was localized using IANA timezone polygon lookup from GPS coordinates "
                                "(OffsetTimeOriginal was absent in metadata). "
                                if utc_method == "iana_timezone_inference"
                                else ""
                            )
                            + "Provided for analyst comparison against visible shadow geometry."
                        ),
                        provenance=Provenance(source_layer="analyzer", extractor="solar_calculator"),
                    )
                )

                solar_el = solar_pos.get("solar_elevation_degrees", 0.0)
                solar_az = solar_pos.get("solar_azimuth_degrees", 0.0)
                if solar_el > 0.5:
                    import math
                    el_rad = math.radians(solar_el)
                    shadow_mult = 1.0 / math.tan(el_rad)
                    shadow_bearing = (solar_az + 180.0) % 360.0

                    shadow_data = {
                        "solar_elevation_degrees": round(solar_el, 2),
                        "solar_azimuth_degrees": round(solar_az, 2),
                        "shadow_bearing_degrees": round(shadow_bearing, 2),
                        "shadow_length_multiplier": round(shadow_mult, 3),
                        "expected_shadow_lengths_meters": {
                            "standing_human_1_8m": round(1.8 * shadow_mult, 2),
                            "utility_pole_5_0m": round(5.0 * shadow_mult, 2),
                            "structure_10_0m": round(10.0 * shadow_mult, 2),
                        },
                        "day_phase": solar_pos.get("day_phase"),
                    }
                    findings.append(
                        Finding(
                            name="astronomical_shadow_geometry",
                            value=shadow_data,
                            tier=5,
                            extractor="solar_calculator",
                            confidence=Confidence.DERIVED,
                            caveat="Computed ground shadow bearing and length multiplier for authenticating physical outdoor shadows and detecting synthetic/composite subjects.",
                            provenance=Provenance(source_layer="analyzer", extractor="solar_calculator"),
                        )
                    )

        if coords_valid and lat_dec is not None and lon_dec is not None and gps_img_dir is not None:
            try:
                img_dir_val = self._convert_rational_to_float(gps_img_dir)
                if img_dir_val is not None:
                    f_mm = self._convert_rational_to_float(focal_len_raw) if focal_len_raw is not None else None
                    f_35 = self._convert_rational_to_float(focal_len_35_raw) if focal_len_35_raw is not None else None

                    cone = OpticalRayCaster.calculate_viewing_cone(
                        lat=lat_dec,
                        lon=lon_dec,
                        heading_deg=img_dir_val,
                        heading_ref=str(gps_img_dir_ref),
                        focal_length_35mm=f_35,
                        focal_length_mm=f_mm,
                        viewing_distance_meters=300.0,
                    )
                    findings.append(
                        Finding(
                            name="optical_viewing_cone",
                            value=cone.to_dict(),
                            tier=5,
                            extractor="optical_raycaster",
                            confidence=Confidence.DERIVED,
                            caveat="Camera optical sightline and field-of-view viewing cone projected onto terrain from compass heading and lens focal length.",
                            provenance=Provenance(source_layer="analyzer", extractor="optical_raycaster"),
                        )
                    )
            except Exception:
                pass

        if date_orig and gps_date:
            date_orig_prefix = str(date_orig).strip().replace(":", "-")[:10]
            gps_date_clean = str(gps_date).strip().replace(":", "-")[:10]
            if dt_capture_utc is not None:
                utc_date_str = dt_capture_utc.astimezone(timezone.utc).strftime("%Y-%m-%d")
                if utc_date_str != gps_date_clean:
                    findings.append(
                        Finding(
                            name="temporal_crosscheck_divergence",
                            value={
                                "datetime_original_date": date_orig_prefix,
                                "datetime_original_utc_date": utc_date_str,
                                "gps_datestamp_date": gps_date_clean,
                                "divergence": "Dates disagree",
                            },
                            tier=5,
                            extractor="temporal_crosscheck",
                            confidence=Confidence.INDICATIVE,
                            caveat="Discrepancy may result from camera clock drift, unsynchronized GPS lock, or manual metadata edit.",
                            provenance=Provenance(source_layer="analyzer", extractor="temporal_crosscheck"),
                        )
                    )
            else:
                try:
                    d_orig = datetime.strptime(date_orig_prefix, "%Y-%m-%d").date()
                    d_gps = datetime.strptime(gps_date_clean, "%Y-%m-%d").date()
                    day_gap = abs((d_orig - d_gps).days)
                except Exception:
                    day_gap = 0
                if day_gap > 1:
                    findings.append(
                        Finding(
                            name="temporal_crosscheck_divergence",
                            value={
                                "datetime_original_date": date_orig_prefix,
                                "gps_datestamp_date": gps_date_clean,
                                "divergence": f"Dates disagree by {day_gap} days",
                            },
                            tier=5,
                            extractor="temporal_crosscheck",
                            confidence=Confidence.INDICATIVE,
                            caveat="Discrepancy may result from camera clock drift, unsynchronized GPS lock, or manual metadata edit.",
                            provenance=Provenance(source_layer="analyzer", extractor="temporal_crosscheck"),
                        )
                    )

        if offset_time and coords_valid and lon_dec is not None and lat_dec is not None:
            try:
                off_str = str(offset_time).strip()
                sign = -1 if off_str.startswith("-") else 1
                clean_off = off_str.lstrip("+-")
                if ":" in clean_off:
                    parts = clean_off.split(":")
                    hours = int(parts[0]) + (int(parts[1]) / 60.0 if len(parts) > 1 else 0.0)
                elif len(clean_off) == 4 and clean_off.isdigit():
                    hours = int(clean_off[:2]) + (int(clean_off[2:]) / 60.0)
                else:
                    hours = float(clean_off)
                claimed_tz_offset = sign * hours

                iana_zone = GeoLocator.get_timezone(lat_dec, lon_dec)

                if iana_zone:
                    is_valid_offset = GeoLocator.is_offset_valid_for_zone(iana_zone, claimed_tz_offset)

                    if not is_valid_offset:
                        valid_offsets = GeoLocator.get_valid_utc_offsets_for_zone(iana_zone)
                        findings.append(
                            Finding(
                                name="timezone_longitude_inconsistency",
                                value={
                                    "claimed_offset_hours": claimed_tz_offset,
                                    "iana_timezone": iana_zone,
                                    "valid_offsets_for_zone": valid_offsets,
                                    "validation_method": "iana_polygon_lookup",
                                },
                                tier=5,
                                extractor="temporal_crosscheck",
                                confidence=Confidence.INDICATIVE,
                                caveat=(
                                    f"Claimed timezone offset UTC{claimed_tz_offset:+.1f} is not a valid offset "
                                    f"for IANA timezone '{iana_zone}' (valid: {valid_offsets}). "
                                    "This may indicate the photo was taken in a different location than the GPS claims, "
                                    "or the device timezone was manually set to a foreign timezone while traveling."
                                ),
                                provenance=Provenance(source_layer="analyzer", extractor="temporal_crosscheck"),
                            )
                        )
                else:
                    expected_tz_approx = lon_dec / 15.0
                    diff = abs(claimed_tz_offset - expected_tz_approx)
                    if diff > 4.0:
                        findings.append(
                            Finding(
                                name="timezone_longitude_inconsistency",
                                value={
                                    "claimed_offset_hours": claimed_tz_offset,
                                    "expected_solar_offset_approx": round(expected_tz_approx, 1),
                                    "discrepancy_hours": round(diff, 1),
                                    "validation_method": "solar_longitude_fallback",
                                },
                                tier=5,
                                extractor="temporal_crosscheck",
                                confidence=Confidence.INCONCLUSIVE,
                                caveat=(
                                    "IANA timezone data unavailable for this location. "
                                    "Falling back to approximate solar longitude offset comparison. "
                                    "This is inherently imprecise and should not be treated as strong evidence."
                                ),
                                provenance=Provenance(source_layer="analyzer", extractor="temporal_crosscheck"),
                            )
                        )
            except Exception:
                pass

        try:
            mtime_epoch = ctx.file_path.stat().st_mtime
            if dt_capture:
                capture_dt_utc = dt_capture_utc or (
                    dt_capture.astimezone(timezone.utc) if dt_capture.tzinfo else dt_capture.replace(tzinfo=timezone.utc)
                )
                capture_epoch = capture_dt_utc.timestamp()
                delta_seconds = mtime_epoch - capture_epoch

                if delta_seconds < -60:
                    abs_delta = abs(delta_seconds)
                    remainder_15min = abs_delta % 900
                    is_timezone_shift = remainder_15min < 120 or remainder_15min > 780

                    if is_timezone_shift and abs_delta < 86400:
                        diagnostics.append(
                            Diagnostic(
                                level="info",
                                message=(
                                    f"Filesystem mtime precedes capture time by {abs(round(delta_seconds))}s "
                                    f"({round(abs_delta / 3600.0, 1)}h), which aligns with an exact timezone "
                                    f"offset boundary. Suppressed as likely timezone conversion artifact."
                                ),
                                source="temporal_crosscheck",
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                name="filesystem_mtime_precedes_capture",
                                value={
                                    "filesystem_mtime_utc": datetime.fromtimestamp(mtime_epoch, timezone.utc).isoformat(),
                                    "claimed_capture_time_utc": capture_dt_utc.isoformat(),
                                    "delta_seconds": round(delta_seconds, 1),
                                    "is_hour_aligned": False,
                                },
                                tier=5,
                                extractor="temporal_crosscheck",
                                confidence=Confidence.INDICATIVE,
                                caveat=(
                                    "Filesystem modification time precedes claimed capture time by a "
                                    "non-hour-aligned interval. Less likely to be a timezone conversion artifact. "
                                    "May indicate timestomping, archive extraction with modified timestamps, "
                                    "or camera clock errors."
                                ),
                                provenance=Provenance(source_layer="analyzer", extractor="temporal_crosscheck"),
                            )
                        )
        except Exception:
            pass

        if coords_valid and lat_dec is not None and lon_dec is not None:
            has_gps_ts = bool(gps_date and gps_time)

            solar_el: Optional[float] = None
            day_ph: Optional[str] = None
            solar_finding = next((f for f in findings if f.name == "solar_position_expected"), None)
            if solar_finding and isinstance(solar_finding.value, dict):
                solar_el = solar_finding.value.get("solar_elevation_degrees")
                day_ph = solar_finding.value.get("day_phase")

            loc_confidence = GeoLocator.compute_location_confidence(
                lat=lat_dec,
                lon=lon_dec,
                dop=dop_value,
                has_gps_timestamp=has_gps_ts,
                solar_elevation=solar_el,
                day_phase=day_ph,
            )

            findings.append(
                Finding(
                    name="gps_location_confidence",
                    value=loc_confidence,
                    tier=5,
                    extractor="geotime_analyzer",
                    confidence=Confidence.DERIVED,
                    caveat=(
                        f"Location confidence level: {loc_confidence['level']} (score: {loc_confidence['score']}). "
                        "Computed from coordinate validity, satellite time presence, dilution of precision, "
                        "and solar position consistency. HIGH confidence requires multiple corroborating signals."
                    ),
                    provenance=Provenance(source_layer="analyzer", extractor="geotime_analyzer"),
                )
            )

        return findings, diagnostics

    def _convert_dms_to_decimal(self, dms_raw: Any, ref: str) -> Optional[float]:
        if dms_raw is None:
            return None

        try:
            if isinstance(dms_raw, (int, float)):
                val = float(dms_raw)
                if not math.isfinite(val):
                    return None
                if ref in ("S", "W"):
                    val = -abs(val)
                return val

            if isinstance(dms_raw, (list, tuple)) and len(dms_raw) >= 3:
                deg = self._convert_rational_to_float(dms_raw[0])
                mins = self._convert_rational_to_float(dms_raw[1])
                secs = self._convert_rational_to_float(dms_raw[2])
                if deg is None or mins is None or secs is None:
                    return None
                dec = abs(deg) + (abs(mins) / 60.0) + (abs(secs) / 3600.0)
                if ref in ("S", "W"):
                    dec = -abs(dec)
                elif deg < 0:
                    dec = -dec
                return dec
        except Exception:
            return None

        return None

    def _convert_rational_to_float(self, val: Any) -> Optional[float]:
        if val is None:
            return None
        try:
            if isinstance(val, (list, tuple)) and len(val) == 2:
                num, den = val
                den_f = float(den)
                if den_f == 0.0:
                    return None
                res = float(num) / den_f
                return res if math.isfinite(res) else None
            res = float(val)
            return res if math.isfinite(res) else None
        except Exception:
            return None

    def _offline_reverse_geocode(self, lat: float, lon: float) -> Optional[Dict[str, Any]]:
        return GeoLocator.reverse_geocode_offline(lat, lon)

    def _parse_tz_offset(self, offset_str: str) -> Optional[timezone]:
        s = offset_str.strip()
        if not s:
            return None
        if s.upper() == "Z":
            return timezone.utc
        try:
            sign = -1 if s.startswith("-") else 1
            body = s.lstrip("+-")
            if ":" in body:
                parts = body.split(":")
                hours = int(parts[0])
                mins = int(parts[1]) if len(parts) > 1 else 0
            elif len(body) == 4 and body.isdigit():
                hours = int(body[:2])
                mins = int(body[2:])
            else:
                hours = int(body)
                mins = 0
            if hours > 14 or mins >= 60:
                return None
            return timezone(timedelta(minutes=sign * (hours * 60 + mins)))
        except Exception:
            return None

    def _parse_datetime(self, date_str: Optional[str]) -> Optional[datetime]:
        if not date_str or not isinstance(date_str, str):
            return None
        s = date_str.strip()
        if not s:
            return None
        try:
            iso_s = s.replace("Z", "+00:00") if s.endswith("Z") else s
            return datetime.fromisoformat(iso_s)
        except Exception:
            pass
        formats = [
            "%Y:%m:%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S",
        ]
        clean_str = s.split(".")[0]
        for fmt in formats:
            try:
                dt = datetime.strptime(clean_str, fmt)
                if fmt.endswith("Z"):
                    return dt.replace(tzinfo=timezone.utc)
                return dt
            except Exception:
                pass
        return None

    def _compute_noaa_solar_position(self, lat: float, lon: float, dt: datetime) -> Optional[Dict[str, Any]]:
        return GeoLocator._compute_noaa_solar_position(lat, lon, dt)
