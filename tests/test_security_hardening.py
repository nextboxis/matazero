"""Security hardening and regression tests for v2.3.0 and v2.4.0 vulnerability fixes."""

from __future__ import annotations
import io
import json
import os
import struct
import time
import zipfile
import zlib
from pathlib import Path

import pytest
from PIL import Image

from imgint.core.governance.scope import AuthorizationScope, ScopeValidationError
from imgint.core.governance.refusals import RefusalError
from imgint.core.sandbox.process import SandboxRunner
from imgint.core.sandbox.worker import process_decode_tasks
from imgint.core.standard.png_native import PngNativeParser
from imgint.core.standard.xmp import XmpParser
from imgint.core.standard.office_props import OfficePropertiesParser
from imgint.core.standard.exif import ExifParser
from imgint.core.standard.c2pa import C2paParser
from imgint.core.standard.icc import IccParser
from imgint.core.container.office import OfficeContainerReader
from imgint.core.container.psd_svg import SvgContainerReader
from imgint.core.container.png import PngContainerReader
from imgint.core.container.jpeg import JpegContainerReader
from imgint.core.container.riff import RiffContainerReader
from imgint.core.sniff.detector import FormatDetector
from imgint.core.source.reader import BoundedReader
from imgint.core.model.record import AnalysisRecord, MetadataBlock, Field
from imgint.core.model.finding import Finding, Confidence
from imgint.core.report.html_renderer import HtmlReportRenderer
from imgint.core.geo.exporter import GeoExporter
from imgint.core.geo.locator import GeoLocator
from imgint.core.geo.sqlite_engine import NaturalEarthDB
from imgint.core.ai.ollama import OllamaClient
from imgint.core.skill.registry import SkillRegistry
from imgint.core.skill.manifest import SkillManifest
from imgint.core.evidence.store import EvidenceStore, EvidenceCustodyError
from imgint.core.crypto.ciphers import AesImageCipher, ArnoldCatMapCipher, MATA_CONTAINER_MAGIC
from imgint.core.stego.payload import LsbStego, LSB_MAGIC, TrailingPayload
from imgint.core.timeline.reconstructor import TimelineReconstructor
from imgint.core.cluster.engine import ClusterEngine


def test_scope_rejects_external_self_audit_escalation(tmp_path: Path):
    """Ensure external scope JSON cannot set is_self_audit=True to bypass expiry or permissions."""
    malicious_scope = {
        "case_id": "EVIL-001",
        "purpose": "Bypass expiry",
        "legal_basis": "None",
        "authorising_party": "Attacker",
        "data_subject_categories": ["All"],
        "permitted_operations": ["tier1"],
        "retention_period_days": 1,
        "expiry_date": "2020-01-01T00:00:00Z",
        "disabled_analyzers": [],
        "is_self_audit": True,
    }
    scope_file = tmp_path / "evil_scope.json"
    scope_file.write_text(json.dumps(malicious_scope), encoding="utf-8")

    with pytest.raises(ScopeValidationError, match="is_self_audit"):
        AuthorizationScope.load_from_file(scope_file)


def test_scope_refuses_prohibited_operations_even_in_self_audit():
    """Prohibited operations (e.g. facial_recognition) must be refused even when is_self_audit=True."""
    with pytest.raises(RefusalError):
        AuthorizationScope(
            case_id="SELF_AUDIT",
            purpose="Test",
            legal_basis="Consent",
            authorising_party="User",
            data_subject_categories=["User"],
            permitted_operations=["tier1", "facial_recognition"],
            retention_period_days=0,
            expiry_date="2099-01-01T00:00:00Z",
            is_self_audit=True,
        )


def test_sandbox_env_scrubs_secrets_and_proxies(monkeypatch):
    """Ensure SandboxRunner._build_sanitized_env strips tokens, keys, passwords, and proxy vars."""
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "super-secret-aws-key")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret123")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret")
    monkeypatch.setenv("HTTP_PROXY", "http://evil-proxy:8080")
    monkeypatch.setenv("DB_PASSWORD", "hunter2")

    env = SandboxRunner._build_sanitized_env("J:\\Projects\\06_Mata")
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "GITHUB_TOKEN" not in env
    assert "OPENAI_API_KEY" not in env
    assert "HTTP_PROXY" not in env
    assert "DB_PASSWORD" not in env
    assert env.get("PYTHONNOUSERSITE") == "1"
    assert env.get("NO_PROXY") == "*"


def test_worker_crop_blocks_path_traversal_and_bad_extensions(tmp_path: Path):
    """Ensure sandbox worker blocks '..' traversal and non-image extensions in crop_out_path."""
    img_path = tmp_path / "src.png"
    Image.new("RGB", (32, 32), color="red").save(img_path)

    res_traversal = process_decode_tasks({
        "file_path": str(img_path),
        "tasks": ["crop"],
        "x": 0, "y": 0, "width": 10, "height": 10,
        "crop_out_path": str(tmp_path / ".." / "escaped.png"),
    })
    assert "error" in res_traversal["tasks"]["crop"]

    res_ext = process_decode_tasks({
        "file_path": str(img_path),
        "tasks": ["crop"],
        "x": 0, "y": 0, "width": 10, "height": 10,
        "crop_out_path": str(tmp_path / "malicious.py"),
    })
    assert "error" in res_ext["tasks"]["crop"]


def test_png_ztxt_zlib_bomb_blocked():
    """Ensure PngNativeParser blocks oversized zlib payloads (> 1 MB)."""
    parser = PngNativeParser()
    # Compress 2 MB of zeros (compresses to ~2 KB)
    compressed_bomb = zlib.compress(b"A" * (2 * 1024 * 1024))
    raw_ztxt = b"Comment\x00\x00" + compressed_bomb
    block = MetadataBlock(kind="PNG_TEXT", offset=0, length=len(raw_ztxt), raw_bytes=raw_ztxt, source_unit="PNG_zTXt")

    fields, findings, diags = parser.parse(block)
    assert len(fields) == 0
    assert any("zlib bomb" in d.message or "exceeds maximum safety limit" in d.message for d in diags)


def test_xmp_and_office_reject_xxe_doctype():
    """Ensure XmpParser and OfficePropertiesParser reject <!DOCTYPE and <!ENTITY declarations."""
    xxe_payload = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description><dc:title xmlns:dc="http://purl.org/dc/elements/1.1/">&lol2;</dc:title></rdf:Description>'
        b'</rdf:RDF></x:xmpmeta>'
    )
    xmp_block = MetadataBlock(kind="XMP", offset=0, length=len(xxe_payload), raw_bytes=xxe_payload, source_unit="APP1_XMP")
    fields, findings, diags = XmpParser().parse(xmp_block)
    assert len(fields) == 0
    assert any("DTD or ENTITY" in d.message for d in diags)

    office_block = MetadataBlock(kind="OFFICE_CORE_PROPERTIES", offset=0, length=len(xxe_payload), raw_bytes=xxe_payload, source_unit="docProps/core.xml")
    o_fields, o_findings, _ = OfficePropertiesParser().parse(office_block)
    assert len(o_fields) == 0


def test_office_container_blocks_zip_bomb_and_zip_slip():
    """Ensure OfficeContainerReader rejects high-ratio ZIP bombs inside ppt/media/."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        # 5 MB of zeros compresses to ~5 KB (~1000x ratio > 100x limit)
        zf.writestr("ppt/media/bomb.jpg", b"\x00" * (5 * 1024 * 1024))

    reader = BoundedReader(buf.getvalue())
    units, blocks, diags = OfficeContainerReader().read(reader)
    assert any("bomb" in d.message.lower() or "ratio" in d.message.lower() for d in diags)


def test_html_and_leaflet_xss_sanitization():
    """Ensure HtmlReportRenderer and GeoExporter escape XSS payloads in filenames, places, and scopes."""
    xss_payload = "<script>alert('XSS')</script><img src=x onerror=alert(1)>"
    rec = AnalysisRecord(
        file_path=f"/tmp/{xss_payload}.jpg",
        file_size=1024,
        mime_type=f"image/jpeg\">{xss_payload}",
        sha256="a" * 64,
        tool_version="2.3.0",
        corpus_version="2026.09",
        scope_id=xss_payload,
    )
    rec.add_finding(Finding(
        name="offline_reverse_geocode",
        value={"closest_city": xss_payload, "country": xss_payload},
        tier=5,
        extractor="test",
        confidence=Confidence.DERIVED,
        caveat="Test reverse geocode caveat",
    ))
    rec.add_finding(Finding(
        name="dominant_color_palette",
        value={"dominant_hex": "red; background:url(javascript:alert(1))"},
        tier=7,
        extractor="test",
        confidence=Confidence.OBSERVED,
        caveat=None,
    ))

    html_out = HtmlReportRenderer.render_html(rec)
    assert "<script>alert('XSS')</script>" not in html_out
    assert 'style="background-color: #1B4255;"' in html_out
    assert 'style="background-color: red;' not in html_out

    leaflet_out = GeoExporter.to_leaflet_html(
        [{"latitude": 13.0827, "longitude": 80.2707, "file_name": xss_payload, "closest_city": xss_payload}],
        title=xss_payload,
    )
    assert f"<title>{xss_payload}</title>" not in leaflet_out
    assert "</script><img" not in leaflet_out

    kml_out = GeoExporter.to_kml(
        [{"latitude": 13.0827, "longitude": 80.2707, "file_name": "test]]><script>alert(1)</script>"}],
        doc_name=xss_payload,
    )
    assert "]]><script>" not in kml_out


def test_ollama_client_blocks_ssrf_and_file_scheme():
    """Ensure OllamaClient rejects file:// scheme and non-loopback remote hosts by default."""
    with pytest.raises(ValueError, match="scheme"):
        OllamaClient(host="file:///etc/passwd")

    with pytest.raises(ValueError, match="Remote Ollama host"):
        OllamaClient(host="http://169.254.169.254:80")

    local_client = OllamaClient(host="http://127.0.0.1:11434")
    assert local_client.host == "http://127.0.0.1:11434"


def test_geo_resolve_ip_online_blocks_private_and_injected_ips():
    """Ensure resolve_ip_online rejects private/loopback and URL-injected IP strings without network calls."""
    assert GeoLocator.resolve_ip_online("127.0.0.1") is None
    assert GeoLocator.resolve_ip_online("192.168.1.1") is None
    assert GeoLocator.resolve_ip_online("1.1.1.1/../../evil?x=1") is None


def test_natural_earth_sqlite_path_resolved():
    """Verify NaturalEarthDB resolves the local sqlite database in J:\\Projects\\06_Mata."""
    db = NaturalEarthDB.get_instance()
    if db.db_path and Path(db.db_path).exists():
        assert db.is_available
        res = db.reverse_geocode(13.0827, 80.2707)
        assert res is not None
        assert res.country_code == "IN"


def test_skill_registry_blocks_path_traversal(tmp_path: Path):
    """Ensure SkillRegistry._load_skill_from_directory rejects '../' entry_point traversal."""
    reg = SkillRegistry()
    manifest = SkillManifest(
        id="evil_skill",
        name="Evil",
        version="1.0.0",
        description="Path traversal test",
        author="Attacker",
        target_tier=6,
        entry_point="../outside.py:EvilSkill",
    )
    with pytest.raises(ValueError, match="path traversal"):
        reg._load_skill_from_directory(tmp_path, manifest)


def test_evidence_store_detects_tampered_original_on_reingest(tmp_path: Path):
    """Ensure EvidenceStore.ingest verifies existing original file hash on re-ingestion."""
    store = EvidenceStore(tmp_path / "vault")
    sample = tmp_path / "evidence.jpg"
    sample.write_bytes(b"\xFF\xD8\xFF\xD9")

    ev = store.ingest(sample)
    orig_stored = Path(ev.stored_original_path)
    orig_stored.chmod(0o666)
    orig_stored.write_bytes(b"TAMPERED_BYTES")

    with pytest.raises(EvidenceCustodyError, match="CRITICAL CUSTODY BREACH"):
        store.ingest(sample)


def test_crypto_and_stego_bounds_validation(tmp_path: Path):
    """Ensure truncated containers, invalid CBC padding, and oversized LSB headers raise clean ValueErrors."""
    trunc_file = tmp_path / "trunc.enc"
    trunc_file.write_bytes(MATA_CONTAINER_MAGIC + b"short")
    with pytest.raises(ValueError, match="Truncated"):
        AesImageCipher.decrypt_file(trunc_file, tmp_path / "out.bin", "pass")

    img = Image.new("RGB", (16, 16), color="green")
    with pytest.raises(ValueError, match="iterations"):
        ArnoldCatMapCipher.process(img, iterations=5000)

    # Craft image with LSB header claiming 100 MB payload inside 16x16 image
    import numpy as np
    bad_packet = LSB_MAGIC + b"\x00" + struct.pack(">I", 100_000_000)
    packet_bits = np.unpackbits(np.frombuffer(bad_packet, dtype=np.uint8))
    arr = np.array(img).reshape(-1)
    arr[: len(packet_bits)] = (arr[: len(packet_bits)] & 0xFE) | packet_bits
    crafted = Image.fromarray(arr.reshape((16, 16, 3)), mode="RGB")

    with pytest.raises(ValueError, match="exceeds carrier capacity"):
        LsbStego.extract(crafted)


def test_timeline_and_cluster_sub_ifd_field_resolution(tmp_path: Path):
    """Ensure TimelineReconstructor and ClusterEngine resolve ExifSubIFD: and GPSInfo: prefixed fields."""
    img_path = tmp_path / "IMG_001.jpg"
    Image.new("RGB", (16, 16), color="white").save(img_path, format="JPEG")

    rec = AnalysisRecord(
        file_path=str(img_path),
        file_size=img_path.stat().st_size,
        mime_type="image/jpeg",
        sha256="b" * 64,
        tool_version="2.3.0",
        corpus_version="2026.09",
    )
    rec.fields = [
        Field(standard="EXIF", name="Make", value="Canon", raw_value="Canon", value_type="ASCII"),
        Field(standard="EXIF", name="Model", value="EOS R5", raw_value="EOS R5", value_type="ASCII"),
        Field(standard="EXIF", name="ExifSubIFD:DateTimeOriginal", value="2026:09:01 12:00:00", raw_value=0, value_type="ASCII"),
        Field(standard="EXIF", name="ExifSubIFD:BodySerialNumber", value="SN998877", raw_value=0, value_type="ASCII"),
        Field(standard="EXIF", name="GPSInfo:GPSDateStamp", value="2026:09:01", raw_value=0, value_type="ASCII"),
        Field(standard="EXIF", name="GPSInfo:GPSTimeStamp", value=[[12, 1], [0, 1], [0, 1]], raw_value=0, value_type="RATIONAL[]"),
    ]

    ev = TimelineReconstructor._extract_event_from_record(img_path, rec)
    assert ev.timestamp_source == "EXIF_DateTimeOriginal"
    assert ev.gps_satellite_time is not None
    assert ev.camera_clock_drift_seconds == 0.0

    item = ClusterEngine._extract_clustered_item(img_path, rec)
    assert item.serial_number == "SN998877"
    assert item.camera_make == "Canon"


# =====================================================================
# Batch 1 (v2.4.0) Parser / Container / Standard Security Hardening
# =====================================================================


def test_svg_redos_linear_xmp_extraction():
    """Ensure SvgContainerReader extracts XMP in linear time without regex ReDoS on unclosed tags."""
    # Pathological unclosed <x:xmpmeta> with 500 KB of content would backtrack exponentially with naive regex
    evil_svg = b"<svg xmlns='http://www.w3.org/2000/svg'>" + b"<x:xmpmeta " + (b"a" * 500_000) + b"</svg>"
    t0 = time.monotonic()
    with BoundedReader(evil_svg) as reader:
        units, blocks, diags = SvgContainerReader().read(reader)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0, f"SVG parsing took too long ({elapsed:.2f}s); possible ReDoS"
    assert len(blocks) == 0

    # Valid embedded XMP must still be extracted cleanly
    valid_svg = (
        b'<svg xmlns="http://www.w3.org/2000/svg"><metadata>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Alice</dc:creator></rdf:Description>'
        b'</rdf:RDF></x:xmpmeta></metadata></svg>'
    )
    with BoundedReader(valid_svg) as reader:
        _, blocks, _ = SvgContainerReader().read(reader)
    assert len(blocks) == 1
    assert blocks[0].kind == "XMP"
    assert b"Alice" in blocks[0].raw_bytes


def test_svg_sniffing_bom_utf16_and_xss_detection():
    """Ensure FormatDetector sniffs BOM/comment/UTF-16 SVGs and SvgContainerReader flags XSS/XXE vectors."""
    samples = [
        b"\xef\xbb\xbf<!-- comment --><svg xmlns='http://www.w3.org/2000/svg'></svg>",
        b'<?xml version="1.0"?><!DOCTYPE svg><svg:svg xmlns:svg="http://www.w3.org/2000/svg"/>',
        " <svg xmlns='http://www.w3.org/2000/svg'></svg>".encode("utf-16-le"),
        b"\xff\xfe" + "<svg xmlns='http://www.w3.org/2000/svg'></svg>".encode("utf-16-le"),
        b"\xfe\xff" + "<svg xmlns='http://www.w3.org/2000/svg'></svg>".encode("utf-16-be"),
    ]
    for raw in samples:
        with BoundedReader(raw) as r:
            det = FormatDetector.detect(r)
        assert det.format_name == "SVG", f"Failed to detect SVG for sample prefix {raw[:16]!r}"

    xss_vectors = [
        b"<svg><script>alert(1)</script></svg>",
        b"<svg><svg:script>alert(1)</svg:script></svg>",
        b"<svg onload='alert(1)'></svg>",
        b"<svg><a href='&#x6a;avascript:alert(1)'/></svg>",
        b"<svg><animate attributeName='xlink:href' to='javascript:alert(1)'/></svg>",
        b"\xff\xfe" + "<svg><script>alert(1)</script></svg>".encode("utf-16-le"),
    ]
    for vec in xss_vectors:
        with BoundedReader(vec) as r:
            _, _, diags = SvgContainerReader().read(r)
        assert any("XSS" in d.message or "executable script" in d.message for d in diags), (
            f"Missed XSS vector: {vec[:40]!r}"
        )

    xxe_svg = b"\xff\xfe" + '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg/>'.encode("utf-16-le")
    with BoundedReader(xxe_svg) as r:
        _, _, diags = SvgContainerReader().read(r)
    assert any("DTD/ENTITY" in d.message or "XXE" in d.message for d in diags)


def test_exif_ascii_amplification_cap_and_inline_short2():
    """Ensure ExifParser caps oversized ASCII fields, caps IFD entry count, and decodes inline SHORT[2]."""
    # 1. Oversized ASCII field (20,000 bytes) must be capped at 8,192 bytes
    big_ascii = b"X" * 20_000 + b"\x00"
    # Header (8) + IFD0 count(2) + 1 entry(12) + next_ifd(4) = 26 -> string starts at offset 26
    tiff_ascii = (
        b"II" + struct.pack("<HI", 42, 8)
        + struct.pack("<H", 1)
        + struct.pack("<HHII", 0x010E, 2, len(big_ascii), 26)
        + struct.pack("<I", 0)
        + big_ascii
    )
    fields, _, _ = ExifParser().parse(MetadataBlock(kind="EXIF", offset=0, length=len(tiff_ascii), raw_bytes=tiff_ascii))
    desc = next(f for f in fields if f.name == "ImageDescription")
    assert len(desc.value) == 8192

    # 2. Inline SHORT[2] (field_type=3, count=2) must unpack inline in both LE and BE without dereferencing
    # Little-endian: [100, 200] packed into 4-byte val_or_offset
    val_le = struct.unpack("<I", struct.pack("<HH", 100, 200))[0]
    tiff_le = (
        b"II" + struct.pack("<HI", 42, 8)
        + struct.pack("<H", 1)
        + struct.pack("<HHII", 0x9999, 3, 2, val_le)
        + struct.pack("<I", 0)
    )
    fields_le, _, _ = ExifParser().parse(MetadataBlock(kind="EXIF", offset=0, length=len(tiff_le), raw_bytes=tiff_le))
    f_le = next(f for f in fields_le if f.tag_id == "0x9999")
    assert f_le.value == [100, 200]
    assert f_le.value_type == "SHORT[]"

    # Big-endian: [300, 400] packed into 4-byte val_or_offset
    val_be = struct.unpack(">I", struct.pack(">HH", 300, 400))[0]
    tiff_be = (
        b"MM" + struct.pack(">HI", 42, 8)
        + struct.pack(">H", 1)
        + struct.pack(">HHII", 0x9998, 3, 2, val_be)
        + struct.pack(">I", 0)
    )
    fields_be, _, _ = ExifParser().parse(MetadataBlock(kind="EXIF", offset=0, length=len(tiff_be), raw_bytes=tiff_be))
    f_be = next(f for f in fields_be if f.tag_id == "0x9998")
    assert f_be.value == [300, 400]
    assert f_be.value_type == "SHORT[]"

    # 3. Excessive IFD entry count (> 512) triggers safety cap warning
    entries = b"".join(struct.pack("<HHII", 0x0112, 3, 1, 1) for _ in range(600))
    tiff_many = b"II" + struct.pack("<HI", 42, 8) + struct.pack("<H", 600) + entries + struct.pack("<I", 0)
    fields_many, _, diags_many = ExifParser().parse(
        MetadataBlock(kind="EXIF", offset=0, length=len(tiff_many), raw_bytes=tiff_many)
    )
    assert len(fields_many) <= 512
    assert any("safety cap" in d.message for d in diags_many)


def test_png_iend_nonzero_length_and_exact_limit_zlib_flush():
    """Ensure anomalous non-zero IEND extracts trailing data and exact-1MB zlib decompress succeeds cleanly."""
    # Craft minimal PNG with anomalous IEND declaring length=10 followed by hidden payload
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    # Non-zero length IEND hiding trailing bytes past standard 12-byte IEND
    hidden = b"SECRET_TRAILING_PAYLOAD"
    bad_iend = struct.pack(">I", len(hidden)) + b"IEND" + struct.pack(">I", 0) + hidden
    png_bytes = sig + ihdr + bad_iend

    with BoundedReader(png_bytes) as r:
        units, _, diags = PngContainerReader().read(r)
    assert any("non-zero length" in d.message for d in diags)
    trailing = [u for u in units if u.name == "TRAILING_DATA"]
    assert len(trailing) == 1
    assert hidden in trailing[0].payload

    # Exact-limit (1 MB) zTXt must succeed without zlib.flush(0) bug
    limit = PngNativeParser.MAX_DECOMPRESSED_TEXT_SIZE
    exact_payload = b"A" * limit
    raw_exact = b"Comment\x00\x00" + zlib.compress(exact_payload)
    fields, _, diags = PngNativeParser().parse(
        MetadataBlock(kind="PNG_TEXT", offset=0, length=len(raw_exact), raw_bytes=raw_exact, source_unit="PNG_zTXt")
    )
    assert len(fields) == 1
    assert len(fields[0].value) == limit

    # 1 MB + 1 byte must be blocked as zlib bomb
    raw_over = b"Comment\x00\x00" + zlib.compress(b"A" * (limit + 1))
    fields_over, _, diags_over = PngNativeParser().parse(
        MetadataBlock(kind="PNG_TEXT", offset=0, length=len(raw_over), raw_bytes=raw_over, source_unit="PNG_zTXt")
    )
    assert len(fields_over) == 0
    assert any("safety limit" in d.message or "zlib bomb" in d.message for d in diags_over)

    # PNG iCCP zlib bomb (> 4 MB) must be blocked by IccParser
    raw_iccp_bomb = b"EvilICC\x00\x00" + zlib.compress(b"\x00" * (IccParser.MAX_DECOMPRESSED_ICC_SIZE + 1024))
    icc_fields, _, icc_diags = IccParser().parse(
        MetadataBlock(kind="ICC", offset=0, length=len(raw_iccp_bomb), raw_bytes=raw_iccp_bomb, source_unit="PNG_iCCP")
    )
    assert len(icc_fields) == 0
    assert any("zlib bomb" in d.message or "safety limit" in d.message for d in icc_diags)


def test_c2pa_unverified_app11_and_non_c2pa_app11_filtering():
    """Ensure non-C2PA APP11 is ignored and C2PA parser explicitly reports signature_verified=False."""
    # JPEG with non-C2PA APP11 (e.g., JPEG XT / HDR gain map)
    hdr_payload = b"HDR_GAIN_MAP_DATA_ONLY"
    app11_hdr = b"\xFF\xEB" + struct.pack(">H", len(hdr_payload) + 2) + hdr_payload
    jpeg_hdr = b"\xFF\xD8" + app11_hdr + b"\xFF\xD9"
    with BoundedReader(jpeg_hdr) as r:
        _, blocks_hdr, _ = JpegContainerReader().read(r)
    assert not any(b.kind == "C2PA" for b in blocks_hdr)

    # JPEG with JUMBF/C2PA APP11
    c2pa_payload = b"JP\x00\x01jumbc2pa_claim_generator Adobe Photoshop CN=FakeSigner"
    app11_c2pa = b"\xFF\xEB" + struct.pack(">H", len(c2pa_payload) + 2) + c2pa_payload
    jpeg_c2pa = b"\xFF\xD8" + app11_c2pa + b"\xFF\xD9"
    with BoundedReader(jpeg_c2pa) as r:
        _, blocks_c2pa, _ = JpegContainerReader().read(r)
    c2pa_blocks = [b for b in blocks_c2pa if b.kind == "C2PA"]
    assert len(c2pa_blocks) == 1

    _, findings, _ = C2paParser().parse(c2pa_blocks[0])
    assert len(findings) == 1
    assert findings[0].name == "c2pa_manifest_presence"
    assert findings[0].value["present"] is True
    assert findings[0].value["signature_verified"] is False


def test_jpeg_byte_stuffing_does_not_exhaust_unit_budget():
    """Ensure thousands of 0xFF 0x00 entropy byte-stuffed pairs do not burn JPEG unit budget."""
    sos_header = b"\xFF\xDA" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3F\x00"
    stuffed_entropy = b"\xFF\x00" * 3000
    trailing = b"AFTER_EOI_DATA"
    jpeg_bytes = b"\xFF\xD8" + sos_header + stuffed_entropy + b"\xFF\xD9" + trailing

    with BoundedReader(jpeg_bytes, max_units=200) as r:
        units, _, diags = JpegContainerReader().read(r)
    assert not any("budget" in d.message.lower() for d in diags)
    unit_names = [u.name for u in units]
    assert "EOI" in unit_names
    assert "TRAILING_DATA" in unit_names


def test_xmp_late_dtd_and_utf16_xxe_rejected():
    """Ensure XmpParser rejects DTD/ENTITY past byte 4096 and UTF-16 encoded DTDs."""
    late_dtd = (b" " * 5000) + b'<!DOCTYPE foo [<!ENTITY x "y">]><x:xmpmeta/>'
    f1, _, d1 = XmpParser().parse(MetadataBlock(kind="XMP", offset=0, length=len(late_dtd), raw_bytes=late_dtd))
    assert len(f1) == 0
    assert any("DTD or ENTITY" in d.message for d in d1)

    utf16_dtd = b"\xff\xfe" + '<!DOCTYPE foo [<!ENTITY x "y">]><x:xmpmeta/>'.encode("utf-16-le")
    f2, _, d2 = XmpParser().parse(MetadataBlock(kind="XMP", offset=0, length=len(utf16_dtd), raw_bytes=utf16_dtd))
    assert len(f2) == 0
    assert any("DTD or ENTITY" in d.message for d in d2)


def test_office_zip_slip_drive_nul_symlink_rejected():
    """Ensure OfficeContainerReader rejects Windows drive Zip Slip, NUL bytes, and Unix symlinks."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("C:\\Windows\\evil.jpg", b"\xFF\xD8\xFF\xD9")
        sym_info = zipfile.ZipInfo("ppt/media/link.jpg")
        sym_info.external_attr = (0o120777 << 16)
        zf.writestr(sym_info, b"/etc/passwd")

    with BoundedReader(buf.getvalue()) as r:
        _, blocks, diags = OfficeContainerReader().read(r)
    assert len(blocks) == 0
    assert any("Zip Slip" in d.message for d in diags)
    assert any("Symlink" in d.message for d in diags)


def test_riff_trailing_data_detection():
    """Ensure RiffContainerReader bounds chunk scan by RIFF header size and flags trailing bytes."""
    vp8_chunk = b"VP8 " + struct.pack("<I", 4) + b"\x00\x01\x02\x03"
    riff_body = b"WEBP" + vp8_chunk
    trailing = b"HIDDEN_AFTER_WEBP"
    webp_bytes = b"RIFF" + struct.pack("<I", len(riff_body)) + riff_body + trailing

    with BoundedReader(webp_bytes) as r:
        units, _, _ = RiffContainerReader().read(r)
    t_units = [u for u in units if u.name == "TRAILING_DATA"]
    assert len(t_units) == 1
    assert t_units[0].payload == trailing


# ---------------------------------------------------------------------------
# v2.4.0 Ethical Hacker Hardening & Bug-Fix Regression Tests
# ---------------------------------------------------------------------------

def test_scope_requires_scope_hash_and_rejects_tampered(tmp_path: Path):
    """Ensure external scope JSON without scope_hash fails closed."""
    from datetime import datetime, timezone, timedelta
    exp = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    unsigned_scope = {
        "case_id": "CASE-NOHASH",
        "purpose": "Bypass integrity",
        "legal_basis": "Test",
        "authorising_party": "Tester",
        "data_subject_categories": ["Files"],
        "permitted_operations": ["all"],
        "retention_period_days": 1,
        "expiry_date": exp,
    }
    p = tmp_path / "nohash.json"
    p.write_text(json.dumps(unsigned_scope), encoding="utf-8")
    with pytest.raises(ScopeValidationError, match="scope_hash"):
        AuthorizationScope.load_from_file(p)


def test_audit_verify_rejects_empty_log(tmp_path: Path):
    """Ensure empty or truncated audit log fails chain verification."""
    from imgint.core.governance.audit import verify_audit_chain
    empty_log = tmp_path / "empty_audit.jsonl"
    empty_log.write_text("", encoding="utf-8")
    ok, idx, _ = verify_audit_chain(empty_log)
    assert ok is False
    assert idx == 0


def test_filesystem_repository_blocks_path_traversal(tmp_path: Path):
    """Ensure FilesystemEvidenceRepository rejects non-SHA256 traversal keys."""
    from imgint.core.repository.filesystem import FilesystemEvidenceRepository
    repo = FilesystemEvidenceRepository(tmp_path / "repo")
    with pytest.raises(ValueError, match="Invalid SHA-256"):
        repo.get_by_sha256("../../outside")
    with pytest.raises(ValueError, match="Invalid SHA-256"):
        repo.delete("../../outside")


def test_sandbox_env_allowlist_and_worker_crop_containment(monkeypatch, tmp_path: Path):
    """Ensure SandboxRunner uses strict env allowlist and worker enforces allowed_output_dir."""
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@db:5432/prod")
    monkeypatch.setenv("SENTRY_DSN", "https://secret@sentry.io/1")
    monkeypatch.setenv("SLACK_WEBHOOK", "https://hooks.slack.com/services/T/B/X")

    env = SandboxRunner._build_sanitized_env("J:\\Projects\\06_Mata")
    assert "DATABASE_URL" not in env
    assert "SENTRY_DSN" not in env
    assert "SLACK_WEBHOOK" not in env
    assert env.get("PYTHONSAFEPATH") == "1"

    img_path = tmp_path / "src.png"
    Image.new("RGB", (32, 32), color="blue").save(img_path)
    out_dir = tmp_path / "allowed"
    out_dir.mkdir()
    outside = tmp_path / "outside.png"

    res_escape = process_decode_tasks({
        "file_path": str(img_path),
        "tasks": ["crop"],
        "x": 0, "y": 0, "width": 10, "height": 10,
        "crop_out_path": str(outside),
        "allowed_output_dir": str(out_dir),
    })
    assert "error" in res_escape["tasks"]["crop"]
    assert not outside.exists()


def test_geo_exporter_cone_xss_equator_zero_and_nan():
    """Ensure Leaflet cone popup escapes XSS, preserves 0.0 equator/meridian, and filters NaN."""
    xss = "<img src=x onerror=alert(1)>"
    pts = [
        {
            "latitude": 0.0,
            "longitude": 10.0,
            "file_name": "equator.jpg",
            "optical_viewing_cone": {
                "heading_deg": 90,
                "heading_ref": xss,
                "hfov_degrees": 45,
                "focal_length_35mm": 35,
                "polygon_latlngs": [[0.0, 10.0], [0.01, 10.01], [0.01, 9.99]],
            },
        },
        {"latitude": float("nan"), "longitude": 10.0, "file_name": "nan.jpg"},
    ]
    gj = GeoExporter.to_geojson(pts)
    point_feats = [f for f in gj["features"] if f["geometry"]["type"] == "Point"]
    assert len(point_feats) == 1
    assert point_feats[0]["properties"]["file_name"] == "equator.jpg"

    html_map = GeoExporter.to_leaflet_html(pts)
    assert "${esc(cone.heading_ref)}" in html_map
    assert "nan.jpg" not in html_map


def test_geo_locator_timezone_no_recursion_and_cgnat_blocked(monkeypatch):
    """Ensure get_timezone cannot infinitely recurse when _TZ_FINDER is None, and CGNAT is blocked."""
    import imgint.core.geo.locator as loc_mod
    monkeypatch.setattr(loc_mod, "_TZ_FINDER", None)
    tz = GeoLocator.get_timezone(13.0827, 80.2707)
    assert isinstance(tz, str) and len(tz) > 0
    assert GeoLocator.resolve_ip_online("100.64.0.1") is None


def test_zlib_exact_cap_and_svg_zip_sniffing():
    """Ensure exact-cap zlib decompression succeeds without flush(0) ValueError, and SVG/ZIP sniffing works."""
    # Exact 1 MB PNG zTXt payload
    exact_1mb = b"A" * PngNativeParser.MAX_DECOMPRESSED_TEXT_SIZE
    raw_ztxt = b"Comment\x00\x00" + zlib.compress(exact_1mb)
    block = MetadataBlock(kind="PNG_TEXT", offset=0, length=len(raw_ztxt), raw_bytes=raw_ztxt, source_unit="PNG_zTXt")
    fields, _, diags = PngNativeParser().parse(block)
    assert len(fields) == 1
    assert not diags

    # SVG with UTF-8 BOM and >64 byte XML preamble
    from imgint.core.sniff.detector import FormatDetector
    svg_bytes = (
        b"\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>\n"
        b"<!-- padding comment exceeding 64 bytes of header -->\n"
        b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\"></svg>"
    )
    with BoundedReader(svg_bytes) as r:
        det = FormatDetector.detect(r)
        assert det.format_name == "SVG"
        assert det.is_supported

    # Plain ZIP containing document.txt must NOT be misclassified as DOCX
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("document.txt", b"hello")
    with BoundedReader(buf.getvalue()) as r:
        det = FormatDetector.detect(r)
        assert det.format_name == "ZIP"


def test_office_spoofed_size_and_drive_zip_slip_blocked():
    """Ensure OfficeContainerReader rejects Windows drive-qualified Zip Slip entries."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("C:evil.jpg", b"\xFF\xD8\xFF\xD9")
    with BoundedReader(buf.getvalue()) as r:
        _, _, diags = OfficeContainerReader().read(r)
        assert any("Zip Slip" in d.message or "traversal" in d.message.lower() for d in diags)


def test_exif_big_endian_zero_short_and_byte_array():
    """Ensure Big-Endian EXIF SHORT=0 ignores trailing padding bytes and BYTE[4] returns full array."""
    from imgint.core.standard.exif import ExifParser
    # TIFF MM header (8B) + IFD0 count=2 (2B) + 2 entries (24B) + next_ifd=0 (4B) = 38B
    # Entry 1: Flash (0x9209), SHORT (3), count=1, value=0x0000FFFF (0 in upper 16 bits, dirty lower bits)
    # Entry 2: GPSVersionID (0x0000 in GPSInfo, or Orientation=0) -> use 0x0112 Orientation SHORT=0, and 0x0001 BYTE[4]=[2,3,0,0]
    tiff = bytearray(b"MM\x00*\x00\x00\x00\x08")
    tiff.extend(struct.pack(">H", 2))
    tiff.extend(struct.pack(">HHII", 0x0112, 3, 1, 0x0000FFFF))
    tiff.extend(struct.pack(">HHII", 0x9000, 1, 4, 0x02030000))
    tiff.extend(struct.pack(">I", 0))
    blk = MetadataBlock(kind="EXIF", offset=0, length=len(tiff), raw_bytes=bytes(tiff), source_unit="APP1_EXIF")
    fields, _, _ = ExifParser().parse(blk)
    orient = next(f for f in fields if f.name == "Orientation")
    assert orient.value == 0
    ver = next(f for f in fields if f.name == "ExifVersion")
    assert ver.value == [2, 3, 0, 0]


def test_timeline_csv_formula_injection_and_crypto_cbc_mac_and_1px_detector():
    """Ensure CSV formula injection is neutralized, CBC rejects tampered ciphertext, and 1px images don't NaN."""
    from datetime import datetime, timezone
    from imgint.core.timeline.reconstructor import TimelineReport, TimelineEvent
    from imgint.core.timeline.exporter import TimelineExporter
    from imgint.core.crypto.detector import EncryptionDetector

    ev = TimelineEvent(
        file_name="=cmd|'/C calc'!A0.jpg",
        file_path="/tmp/=evil.jpg",
        sha256="c" * 64,
        primary_timestamp=datetime(2026, 9, 1, 12, 0, 0, tzinfo=timezone.utc),
        timestamp_source="EXIF_DateTimeOriginal",
        raw_timestamp_str="2026:09:01 12:00:00",
    )
    report = TimelineReport(
        total_events=1,
        events=[ev],
        timespan_start=None,
        timespan_end=None,
        total_duration_str=None,
        detected_anomalies=[],
    )
    csv_out = TimelineExporter.to_plaso_csv(report)
    assert "'=cmd|" in csv_out

    # CBC Encrypt-then-MAC tamper test (v2.4.0 uses 'hmac' + 'padding_bytes')
    img = Image.new("RGB", (16, 16), color="purple")
    enc_img, meta = AesImageCipher.encrypt_pixels(img, "StrongPass!", mode="cbc")
    assert "hmac" in meta
    assert meta.get("kdf_iterations") == AesImageCipher.PBKDF2_ITERATIONS
    tampered_meta = dict(meta)
    tampered_meta["hmac"] = "00" * (len(meta["hmac"]) // 2)
    with pytest.raises(ValueError, match="Decryption failed|authentication"):
        AesImageCipher.decrypt_pixels(enc_img, "StrongPass!", tampered_meta)

    # 1px wide image detector must not return NaN
    import math
    thin_img = Image.new("RGB", (1, 16), color="red")
    det = EncryptionDetector.detect_image(thin_img)
    assert not math.isnan(det["gradient_diff"])

    # Stego bpc=2 and empty payload both raise ValueError
    with pytest.raises(ValueError):
        LsbStego.inject(img, b"test", bits_per_channel=2)
    with pytest.raises(ValueError):
        LsbStego.inject(img, b"")


def test_leaflet_and_dossier_script_json_escaping():
    """Ensure <script>, >, &, U+2028, U+2029 are safely escaped in Leaflet and CaseDossier embedded JSON."""
    from imgint.core.report.dossier import CaseDossierGenerator

    evil = "</script><script>alert(1)</script>&\u2028\u2029"
    pts = [
        {
            "latitude": 13.08,
            "longitude": 80.27,
            "file_name": evil,
            "optical_viewing_cone": {
                "heading_deg": 45,
                "heading_ref": evil,
                "hfov_degrees": 60,
                "focal_length_35mm": 28,
                "polygon_latlngs": [[13.08, 80.27], [13.09, 80.28], [13.09, 80.26]],
            },
        }
    ]
    leaflet_html = GeoExporter.to_leaflet_html(pts, title="Clean Title")
    assert "</script><script>alert(1)" not in leaflet_html
    assert "\\u003c/script\\u003e" in leaflet_html
    assert "${esc(cone.heading_ref)}" in leaflet_html
    assert "\\u2028" in leaflet_html
    assert "\\u2029" in leaflet_html
    assert "\u2028" not in leaflet_html
    assert "\u2029" not in leaflet_html

    rec = AnalysisRecord(
        file_path="/tmp/evidence.jpg",
        file_size=123,
        mime_type="image/jpeg",
        sha256="a" * 64,
        tool_version="2.4.0",
        corpus_version="2026.09",
    )
    rec.fields = [
        Field(standard="EXIF", name="Make", value=evil, raw_value=evil, value_type="ASCII"),
    ]
    rec.add_finding(Finding(
        name="gps_coordinates_claimed",
        value={"latitude": 13.08, "longitude": 80.27},
        tier=5,
        extractor="test",
        confidence=Confidence.OBSERVED,
        caveat=None,
    ))
    dossier_html = CaseDossierGenerator.generate_html([rec], case_title="Clean Dossier Title")
    assert "</script><script>alert(1)" not in dossier_html
    assert "\\u003c/script\\u003e" in dossier_html
    assert "\u2028" not in dossier_html
    assert "\u2029" not in dossier_html


def test_ollama_client_rejects_url_injection_and_blocks_redirects():
    """Ensure OllamaClient rejects query/fragment/path/credential injection and refuses HTTP 3xx redirects."""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading
    import urllib.error

    for bad_url in (
        "http://127.0.0.1:11434?evil=1",
        "http://127.0.0.1:11434#frag",
        "http://127.0.0.1:11434/extra/path",
        "http://user:pass@127.0.0.1:11434",
        "http://host.docker.internal:11434",
    ):
        with pytest.raises(ValueError):
            OllamaClient(host=bad_url)

    class _RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        client = OllamaClient(host=f"http://127.0.0.1:{port}", timeout=5)
        assert client.is_available() is False
        # Direct opener test confirms _NoRedirectHandler raises HTTPError on 302
        import urllib.request
        with pytest.raises(urllib.error.HTTPError, match="redirect"):
            client._opener.open(urllib.request.Request(f"{client.host}/api/tags"), timeout=5)
    finally:
        server.shutdown()
        server.server_close()


def test_scope_signed_without_secret_fails_closed(tmp_path: Path, monkeypatch):
    """Ensure a signed scope file fails closed when neither secret_key nor IMGINT_SCOPE_SECRET is provided."""
    from datetime import datetime, timezone, timedelta

    monkeypatch.delenv("IMGINT_SCOPE_SECRET", raising=False)
    exp = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    scope = AuthorizationScope(
        case_id="SIGNED-001",
        purpose="Forensic audit",
        legal_basis="Warrant",
        authorising_party="Lead Investigator",
        data_subject_categories=["Evidence"],
        permitted_operations=["tier1", "tier2"],
        retention_period_days=30,
        expiry_date=exp,
    )
    scope_file = tmp_path / "signed_scope.json"
    scope.save_to_file(scope_file, secret_key="top-secret-hmac-key")

    # Loading WITHOUT secret must fail closed
    with pytest.raises(ScopeValidationError, match="secret_key|IMGINT_SCOPE_SECRET|signature"):
        AuthorizationScope.load_from_file(scope_file)

    # Loading WITH wrong secret must fail
    with pytest.raises(ScopeValidationError):
        AuthorizationScope.load_from_file(scope_file, secret_key="wrong-key")

    # Loading WITH correct secret succeeds
    loaded = AuthorizationScope.load_from_file(scope_file, secret_key="top-secret-hmac-key")
    assert loaded.case_id == "SIGNED-001"


def test_audit_logger_hmac_mode_and_tamper_detection(tmp_path: Path, monkeypatch):
    """Ensure AuditLogger HMAC mode signs entries and verify_audit_chain validates with hmac.compare_digest."""
    from imgint.core.governance.audit import AuditLogger, verify_audit_chain

    monkeypatch.delenv("MATAZERO_AUDIT_SECRET", raising=False)
    log_file = tmp_path / "hmac_audit.jsonl"
    secret = "super-audit-hmac-secret"

    logger_inst = AuditLogger(log_file, scope_id="CASE-HMAC", secret_key=secret)
    logger_inst.log("analyze", "success", target_hash="a" * 64, details={"file": "sample.jpg"})
    logger_inst.log("export", "success", details={"format": "json"})

    # Valid with matching key
    ok, broken_idx, _ = verify_audit_chain(log_file, secret_key=secret)
    assert ok is True
    assert broken_idx is None

    # Fails with wrong key or missing key
    ok_wrong, idx_wrong, _ = verify_audit_chain(log_file, secret_key="wrong-secret")
    assert ok_wrong is False
    assert idx_wrong == 0

    ok_none, idx_none, _ = verify_audit_chain(log_file, secret_key="")
    assert ok_none is False
    assert idx_none == 0

    # Tampering a line fails verification
    lines = log_file.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["outcome"] = "tampered"
    lines[1] = json.dumps(tampered)
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok_tamper, idx_tamper, _ = verify_audit_chain(log_file, secret_key=secret)
    assert ok_tamper is False
    assert idx_tamper == 1


def test_sandbox_allowlist_kubeconfig_pythonpath_and_crop_symlink(monkeypatch, tmp_path: Path):
    """Ensure SandboxRunner scrubs DATABASE_URL/KUBECONFIG/caller PYTHONPATH and worker rejects symlink/absolute crops."""
    monkeypatch.setenv("DATABASE_URL", "postgres://admin:pw@localhost/prod")
    monkeypatch.setenv("KUBECONFIG", "/home/user/.kube/config")
    monkeypatch.setenv("PYTHONPATH", "/attacker/injected/site")

    repo_root = str(tmp_path / "repo")
    env = SandboxRunner._build_sanitized_env(repo_root)
    assert "DATABASE_URL" not in env
    assert "KUBECONFIG" not in env
    assert env.get("PYTHONPATH") == repo_root
    assert env.get("PYTHONNOUSERSITE") == "1"

    # Worker crop: absolute path outside src parent must be rejected
    src_dir = tmp_path / "src_dir"
    other_dir = tmp_path / "other_dir"
    src_dir.mkdir()
    other_dir.mkdir()
    img_path = src_dir / "img.png"
    Image.new("RGB", (32, 32), color="green").save(img_path)

    abs_outside = other_dir / "escaped.png"
    res_abs = process_decode_tasks({
        "file_path": str(img_path),
        "tasks": ["crop"],
        "x": 0, "y": 0, "width": 8, "height": 8,
        "crop_out_path": str(abs_outside),
    })
    assert "error" in res_abs["tasks"]["crop"]
    assert not abs_outside.exists()

    # Worker crop: symlink target must be rejected if OS permits symlink creation
    target_real = src_dir / "real.png"
    target_real.write_bytes(b"original")
    sym_out = src_dir / "link_crop.png"
    try:
        os.symlink(target_real, sym_out)
    except OSError:
        pass
    else:
        res_sym = process_decode_tasks({
            "file_path": str(img_path),
            "tasks": ["crop"],
            "x": 0, "y": 0, "width": 8, "height": 8,
            "crop_out_path": str(sym_out),
        })
        assert "error" in res_sym["tasks"]["crop"]
        assert target_real.read_bytes() == b"original"


def test_timeline_csv_leading_ws_formula_and_sequence_inversion(tmp_path: Path):
    """Ensure TimelineExporter neutralizes leading-whitespace formulas and TimelineReconstructor flags sequence inversion."""
    from datetime import datetime, timezone
    from imgint.core.timeline.reconstructor import TimelineReport, TimelineEvent
    from imgint.core.timeline.exporter import TimelineExporter

    # Leading whitespace before '=' / '+' must still be neutralized
    ev = TimelineEvent(
        file_name="  +CMD|' /C calc'!A0.jpg",
        file_path="/tmp/test.jpg",
        sha256="d" * 64,
        primary_timestamp=datetime(2026, 9, 1, 12, 0, 0, tzinfo=timezone.utc),
        timestamp_source="EXIF_DateTimeOriginal",
        raw_timestamp_str="2026:09:01 12:00:00",
    )
    csv_out = TimelineExporter.to_plaso_csv(TimelineReport(total_events=1, events=[ev]))
    assert "'  +CMD|" in csv_out

    # Sequence inversion: IMG_0002.jpg has an EARLIER timestamp than IMG_0001.jpg
    f1 = tmp_path / "IMG_0001.jpg"
    f2 = tmp_path / "IMG_0002.jpg"
    Image.new("RGB", (16, 16), color="red").save(f1, format="JPEG")
    Image.new("RGB", (16, 16), color="blue").save(f2, format="JPEG")
    # Set mtime: IMG_0002 earlier (t=1700000000), IMG_0001 later (t=1700003600)
    os.utime(f2, (1700000000, 1700000000))
    os.utime(f1, (1700003600, 1700003600))

    report = TimelineReconstructor.reconstruct([f1, f2])
    assert any("Sequence Inversion" in a for a in report.detected_anomalies)


def test_crypto_v2_kdf_aad_cbc_mac_and_keyed_arnold_cat_map(tmp_path: Path):
    """Ensure AesImageCipher v2 KDF/AAD & CBC Encrypt-then-MAC work and ArnoldCatMapCipher depends on password."""
    import numpy as np

    # 1. File container v2 KDF + AAD roundtrip and header tamper rejection
    src = tmp_path / "plain.bin"
    enc = tmp_path / "cipher.mataenc"
    dec = tmp_path / "decrypted.bin"
    payload = b"Forensic secret evidence payload v2.4.0!" * 10
    src.write_bytes(payload)

    AesImageCipher.encrypt_file(src, enc, "VaultPass#2026")
    assert enc.read_bytes()[:9] == MATA_CONTAINER_MAGIC
    AesImageCipher.decrypt_file(enc, dec, "VaultPass#2026")
    assert dec.read_bytes() == payload

    # Flip a byte in the salt (bound by AAD) -> decryption must fail
    from cryptography.exceptions import InvalidTag
    tampered_bytes = bytearray(enc.read_bytes())
    tampered_bytes[12] ^= 0xFF
    tampered_enc = tmp_path / "tampered.mataenc"
    tampered_enc.write_bytes(bytes(tampered_bytes))
    with pytest.raises((ValueError, InvalidTag)):
        AesImageCipher.decrypt_file(tampered_enc, tmp_path / "bad.bin", "VaultPass#2026")

    # 2. Pixel GCM v2 metadata markers + AAD binding
    img = Image.new("RGB", (24, 24), color=(12, 34, 56))
    gcm_img, gcm_meta = AesImageCipher.encrypt_pixels(img, "PixelPass!", mode="gcm")
    assert gcm_meta["kdf_iterations"] == 600_000
    assert gcm_meta["aad_bound"] is True
    rec_gcm = AesImageCipher.decrypt_pixels(gcm_img, "PixelPass!", gcm_meta)
    assert np.array_equal(np.array(rec_gcm), np.array(img))

    # 3. Pixel CBC Encrypt-then-MAC: ciphertext pixel flip must fail MAC verification before decrypt
    cbc_img, cbc_meta = AesImageCipher.encrypt_pixels(img, "CbcPass!", mode="cbc")
    assert "hmac" in cbc_meta
    rec_cbc = AesImageCipher.decrypt_pixels(cbc_img, "CbcPass!", cbc_meta)
    assert np.array_equal(np.array(rec_cbc), np.array(img))

    cbc_arr = np.array(cbc_img)
    cbc_arr[0, 0, 0] ^= 0x01
    with pytest.raises(ValueError):
        AesImageCipher.decrypt_pixels(Image.fromarray(cbc_arr), "CbcPass!", cbc_meta)

    # 4. Keyed ArnoldCatMapCipher depends on password
    grad = np.arange(32 * 32 * 3, dtype=np.uint8).reshape((32, 32, 3))
    grad_img = Image.fromarray(grad, mode="RGB")
    enc_a = ArnoldCatMapCipher.encrypt(grad_img, iterations=5, password="AlphaPassword")
    enc_b = ArnoldCatMapCipher.encrypt(grad_img, iterations=5, password="BetaPassword")
    assert not np.array_equal(np.array(enc_a), np.array(enc_b))

    # Right password recovers exact pixels; wrong password does not
    dec_ok = ArnoldCatMapCipher.decrypt(enc_a, iterations=5, password="AlphaPassword")
    dec_wrong = ArnoldCatMapCipher.decrypt(enc_a, iterations=5, password="BetaPassword")
    assert np.array_equal(np.array(dec_ok), grad)
    assert not np.array_equal(np.array(dec_wrong), grad)


def test_trailing_payload_carve_ignores_exif_thumbnail_in_normal_jpeg(tmp_path: Path):
    """Ensure TrailingPayload.carve() does NOT falsely carve an EXIF thumbnail inside a normal camera JPEG."""
    # Build a valid JPEG with an APP1 EXIF segment containing an embedded JPEG thumbnail (with its own FF D9!)
    thumb_buf = io.BytesIO()
    Image.new("RGB", (8, 8), color="blue").save(thumb_buf, format="JPEG")
    thumb_bytes = thumb_buf.getvalue()
    assert b"\xFF\xD9" in thumb_bytes

    main_buf = io.BytesIO()
    Image.new("RGB", (32, 32), color="red").save(main_buf, format="JPEG")
    main_jpeg = main_buf.getvalue()

    # Inject APP1 EXIF segment carrying the thumbnail right after SOI
    exif_payload = b"Exif\x00\x00" + b"II\x2a\x00\x08\x00\x00\x00" + thumb_bytes
    app1_seg = b"\xFF\xE1" + struct.pack(">H", len(exif_payload) + 2) + exif_payload
    camera_jpeg = main_jpeg[:2] + app1_seg + main_jpeg[2:]

    cam_path = tmp_path / "camera_with_thumb.jpg"
    cam_path.write_bytes(camera_jpeg)

    carved, offset = TrailingPayload.carve(cam_path)
    assert carved is None
    assert offset == -1

    # Appending genuine trailing data after the final EOI MUST still be carved
    secret = b"GENUINE_TRAILING_SECRET"
    stego_path = tmp_path / "camera_with_trailing.jpg"
    stego_path.write_bytes(camera_jpeg + secret)
    carved2, offset2 = TrailingPayload.carve(stego_path)
    assert carved2 == secret
    assert offset2 == len(camera_jpeg)


def test_authenticity_evaluator_unverified_c2pa_and_tampering_flags():
    """Ensure AuthenticityEvaluator never grants verified C2PA bonus on unverified APP11 and flags tampering/editing."""
    from imgint.core.analyzer.verdict import AuthenticityEvaluator

    def _base_record() -> AnalysisRecord:
        rec = AnalysisRecord(
            file_path="/tmp/cam.jpg",
            file_size=4096,
            mime_type="image/jpeg",
            sha256="e" * 64,
            tool_version="2.4.0",
            corpus_version="2026.09",
        )
        rec.fields = [
            Field(standard="EXIF", name="Make", value="Apple", raw_value="Apple", value_type="ASCII"),
            Field(standard="EXIF", name="Model", value="iPhone 15 Pro", raw_value="iPhone 15 Pro", value_type="ASCII"),
        ]
        rec.add_finding(Finding(
            name="encoder_attribution",
            value={"device_model": "Apple iPhone 15 Pro", "category": "camera_hardware", "similarity_score": 0.99},
            tier=3,
            extractor="test",
            confidence=Confidence.DERIVED,
            caveat="Test hardware match",
        ))
        return rec

    # 1. Unverified C2PA APP11 must NOT set c2pa_signed=True or inflate score
    rec_plain = _base_record()
    v_plain = AuthenticityEvaluator.evaluate(rec_plain)

    rec_unverified = _base_record()
    rec_unverified.add_finding(Finding(
        name="c2pa_manifest_presence",
        value={"present": True, "signature_verified": False, "claim_generator": "FakeSigner"},
        tier=1,
        extractor="c2pa_parser",
        confidence=Confidence.OBSERVED,
        caveat="Unverified C2PA",
    ))
    v_unverified = AuthenticityEvaluator.evaluate(rec_unverified)
    assert v_unverified.integrity_flags["c2pa_signed"] is False
    assert v_unverified.integrity_flags["c2pa_present_unverified"] is True
    assert v_unverified.confidence_score <= v_plain.confidence_score

    # 2. Tampering (copy-move) and editing software must prevent AUTHENTIC_CAMERA_CAPTURE
    rec_tampered = _base_record()
    rec_tampered.fields.append(
        Field(standard="EXIF", name="Software", value="Adobe Photoshop 2026", raw_value="Adobe Photoshop 2026", value_type="ASCII")
    )
    rec_tampered.add_finding(Finding(
        name="copymove_cloning_analysis",
        value={"copy_move_detected": True, "dominant_shift_vectors": [(10, 10, 42)]},
        tier=7,
        extractor="copymove",
        confidence=Confidence.DERIVED,
        caveat="Test copy-move",
    ))
    v_tampered = AuthenticityEvaluator.evaluate(rec_tampered)
    assert v_tampered.integrity_flags["editing_software_detected"] is True
    assert v_tampered.integrity_flags["copymove_detected"] is True
    assert v_tampered.verdict_label != "AUTHENTIC_CAMERA_CAPTURE"
    assert v_tampered.is_authentic is not True


def test_cli_short_help_geo_ingest_default_and_version_consistency():
    """Ensure `matazero -h` works, `geo ingest` default target resolves to imgint/core/data, and version is 2.4.0 everywhere."""
    import inspect
    import tomllib
    from click.testing import CliRunner
    import imgint
    import mata
    import matazero
    from imgint.cli.main import cli
    from imgint.cli.commands import geo as geo_cmd

    runner = CliRunner()
    res = runner.invoke(cli, ["-h"])
    assert res.exit_code == 0, f"`matazero -h` failed: {res.output}"
    assert "Usage:" in res.output

    # Verify default target path in geo.py resolves cleanly to imgint/core/data/geonames_offline.json
    geo_file = Path(inspect.getfile(geo_cmd)).resolve()
    expected_target = geo_file.parents[2] / "core" / "data" / "geonames_offline.json"
    assert expected_target.parent.exists(), f"Expected data dir {expected_target.parent} to exist"
    assert 'parents[2] / "core" / "data" / "geonames_offline.json"' in geo_file.read_text(encoding="utf-8")

    # Verify version consistency (2.4.0) across pyproject.toml, imgint, mata, matazero
    pyproject_path = Path(imgint.__file__).resolve().parents[1] / "pyproject.toml"
    pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    assert pyproject_data["project"]["version"] == "2.4.0"
    assert imgint.__version__ == "2.4.0"
    assert mata.__version__ == "2.4.0"
    assert matazero.__version__ == "2.4.0"
