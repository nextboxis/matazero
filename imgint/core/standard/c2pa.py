"""C2PA / JUMBF manifest and assertion parser per SRD FR-2.11."""

from __future__ import annotations
import re
from typing import Dict, List, Tuple
from imgint.core.model.finding import Finding, Confidence, Provenance
from imgint.core.model.record import MetadataBlock, Field, Diagnostic
from imgint.core.standard.base import BlockParser


class C2paParser(BlockParser):
    """Detects and parses C2PA / JUMBF authenticity manifest blocks and action assertions."""

    def handles(self, kind: str) -> bool:
        return kind in ("C2PA", "JUMBF")

    def parse(
        self, block: MetadataBlock
    ) -> Tuple[List[Field], List[Finding], List[Diagnostic]]:
        fields: List[Field] = []
        findings: List[Finding] = []
        diagnostics: List[Diagnostic] = []

        data = block.raw_bytes
        has_jumbf = b"jumb" in data or b"c2pa" in data or b"c2ma" in data
        if not has_jumbf:
            diagnostics.append(
                Diagnostic(
                    level="info",
                    message="APP11/JUMBF block does not contain valid C2PA/JUMBF signatures; skipping C2PA claim.",
                    source="c2pa_parser",
                    offset=block.offset,
                )
            )
            return fields, findings, diagnostics

        claim_generator = "Unknown"
        actions_found: List[str] = []

        if b"claim_generator" in data:
            idx = data.find(b"claim_generator")
            claim_bytes = data[idx : idx + 200]
            text = claim_bytes.decode("utf-8", errors="ignore")
            m = re.search(r'claim_generator["\s:]+([^"\r\n,}]+)', text)
            if m:
                claim_generator = m.group(1).strip().strip('"')
            else:
                claim_generator = "C2PA_Manifest"

        known_actions = [
            b"c2pa.created",
            b"c2pa.cropped",
            b"c2pa.filtered",
            b"c2pa.color_adjustments",
            b"c2pa.resized",
            b"c2pa.placed",
            b"c2pa.transcoded",
            b"c2pa.edited",
        ]
        for act in known_actions:
            if act in data:
                actions_found.append(act.decode("ascii"))

        signer_info = "Unverified self-contained assertion (COSE/X.509 signature not cryptographically verified)"
        if b"CN=" in data or b"OU=" in data:
            signer_info = "X.509 Certificate Material Present (Cryptographic trust chain NOT verified offline)"

        fields.append(
            Field(
                standard="C2PA",
                name="ManifestPresent",
                value=has_jumbf,
                raw_value=has_jumbf,
                value_type="BOOL",
                offset=block.offset,
                value_offset=block.offset,
                length=block.length,
            )
        )
        if actions_found:
            fields.append(
                Field(
                    standard="C2PA",
                    name="DeclaredActions",
                    value=", ".join(actions_found),
                    raw_value=actions_found,
                    value_type="STRING",
                    offset=block.offset,
                    value_offset=block.offset,
                    length=block.length,
                )
            )

        findings.append(
            Finding(
                name="c2pa_manifest_presence",
                value={
                    "present": True,
                    "signature_verified": False,
                    "box_type": "jumb",
                    "claim_generator": claim_generator,
                    "actions_history": actions_found,
                    "signature_status": signer_info,
                    "byte_length": len(data),
                },
                tier=1,
                extractor="c2pa_parser",
                confidence=Confidence.OBSERVED,
                caveat="C2PA manifest presence observed, but cryptographic COSE signature and X.509 trust-chain validation are not performed; an attacker can inject unverified JUMBF headers.",
                provenance=Provenance(
                    source_layer="standard",
                    extractor="c2pa_parser",
                    offset=block.offset,
                    length=block.length,
                    standard="C2PA",
                ),
            )
        )

        return fields, findings, diagnostics
