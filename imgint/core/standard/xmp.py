"""XMP parser with safe entity-disabled XML parsing per SRD FR-2.4, FR-2.5, and NFR-1.7."""

from __future__ import annotations
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple
from imgint.core.model.finding import Finding, Confidence, Provenance
from imgint.core.model.record import MetadataBlock, Field, Diagnostic
from imgint.core.standard.base import BlockParser


class XmpParser(BlockParser):
    """Safely parses XMP RDF/XML metadata without resolving external entities."""

    def handles(self, kind: str) -> bool:
        return kind in ("XMP", "XMP_EXT")

    def parse(
        self, block: MetadataBlock
    ) -> Tuple[List[Field], List[Finding], List[Diagnostic]]:
        fields: List[Field] = []
        findings: List[Finding] = []
        diagnostics: List[Diagnostic] = []

        data = block.raw_bytes
        if len(data) > 2 * 1024 * 1024:
            diagnostics.append(
                Diagnostic(
                    level="warning",
                    message="XMP XML parsing diagnostic: XMP XML payload exceeds 2MB safety cap",
                    source="xmp_parser",
                    offset=block.offset,
                )
            )
            return fields, findings, diagnostics

        normalized_upper = data.replace(b"\x00", b"").upper()
        if any(tok in normalized_upper for tok in (b"<!DOCTYPE", b"<!ENTITY", b"<!ELEMENT", b"<!ATTLIST")):
            diagnostics.append(
                Diagnostic(
                    level="warning",
                    message="XMP XML parsing diagnostic: XMP XML contains forbidden DTD or ENTITY declarations (XXE/Billion Laughs protection)",
                    source="xmp_parser",
                    offset=block.offset,
                )
            )
            return fields, findings, diagnostics

        try:
            if data.startswith((b"\xff\xfe", b"\xfe\xff")):
                xml_text = data.decode("utf-16", errors="replace")
            else:
                xml_text = data.decode("utf-8", errors="replace")
        except Exception:
            xml_text = str(data)

        start_idx = xml_text.find("<")
        if start_idx == -1:
            return fields, findings, diagnostics

        clean_xml = xml_text[start_idx:]
        end_idx = clean_xml.rfind(">")
        if end_idx != -1:
            clean_xml = clean_xml[: end_idx + 1]

        try:
            if len(clean_xml) > 2 * 1024 * 1024:
                raise ValueError("XMP XML payload exceeds 2MB safety cap")
            upper_full = clean_xml.upper()
            if any(tok in upper_full for tok in ("<!DOCTYPE", "<!ENTITY", "<!ELEMENT", "<!ATTLIST")):
                raise ValueError("XMP XML contains forbidden DTD or ENTITY declarations (XXE/Billion Laughs protection)")
            parser = ET.XMLParser()
            root = ET.fromstring(clean_xml, parser=parser)

            MAX_XMP_FIELDS = 2048
            for elem in root.iter():
                if len(fields) >= MAX_XMP_FIELDS:
                    diagnostics.append(
                        Diagnostic(
                            level="warning",
                            message=f"XMP element/attribute count exceeded safety cap ({MAX_XMP_FIELDS}); truncating",
                            source="xmp_parser",
                            offset=block.offset,
                        )
                    )
                    break
                tag = elem.tag
                if "}" in tag:
                    tag_name = tag.split("}", 1)[1]
                else:
                    tag_name = tag

                text = (elem.text or "").strip()
                if text and tag_name not in ("RDF", "Description", "xmpmeta"):
                    val_len = len(text.encode("utf-8", errors="replace"))
                    fields.append(
                        Field(
                            standard="XMP",
                            tag_id=tag,
                            name=f"xmp:{tag_name}",
                            value=text[:8192],
                            raw_value=text[:8192],
                            value_type="STRING",
                            offset=block.offset,
                            value_offset=block.offset,
                            length=val_len,
                        )
                    )

                for attr_key, attr_val in elem.attrib.items():
                    if len(fields) >= MAX_XMP_FIELDS:
                        break
                    attr_name = attr_key.split("}", 1)[1] if "}" in attr_key else attr_key
                    if attr_val and not attr_name.startswith("xmlns"):
                        val_str = str(attr_val)[:8192]
                        val_len = len(val_str.encode("utf-8", errors="replace"))
                        fields.append(
                            Field(
                                standard="XMP",
                                tag_id=attr_key,
                                name=f"xmp:{attr_name}",
                                value=val_str,
                                raw_value=val_str,
                                value_type="STRING",
                                offset=block.offset,
                                value_offset=block.offset,
                                length=val_len,
                            )
                        )
                        if attr_name.lower() in ("modifydate", "createdate", "metadatadate", "history", "creator", "format"):
                            findings.append(
                                Finding(
                                    name=f"xmp_{attr_name.lower()}",
                                    value=val_str,
                                    tier=1,
                                    extractor="xmp_parser",
                                    confidence=Confidence.OBSERVED,
                                    caveat=None,
                                    provenance=Provenance(
                                        source_layer="standard",
                                        extractor="xmp_parser",
                                        offset=block.offset,
                                        length=val_len,
                                        standard="XMP",
                                        tag_id=attr_key,
                                    ),
                                )
                            )

            findings.append(
                Finding(
                    name="xmp_packet_present",
                    value={"byte_length": len(block.raw_bytes), "tag_count": len(fields)},
                    tier=1,
                    extractor="xmp_parser",
                    confidence=Confidence.OBSERVED,
                    caveat=None,
                    provenance=Provenance(
                        source_layer="standard",
                        extractor="xmp_parser",
                        offset=block.offset,
                        length=block.length,
                        standard="XMP",
                    ),
                )
            )

        except Exception as e:
            diagnostics.append(
                Diagnostic(
                    level="warning",
                    message=f"XMP XML parsing diagnostic: {e}",
                    source="xmp_parser",
                    offset=block.offset,
                )
            )

        return fields, findings, diagnostics
