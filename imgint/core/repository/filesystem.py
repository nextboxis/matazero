"""Filesystem-backed Evidence Repository implementation."""

from __future__ import annotations
import json
import re
from pathlib import Path
from typing import List, Optional

from imgint.core.model.record import AnalysisRecord
from imgint.core.repository.base import EvidenceRepository
from imgint.core.report.renderer import ReportRenderer

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class FilesystemEvidenceRepository(EvidenceRepository):
    """Stores and queries forensic analysis records as JSON files on the local filesystem."""

    def __init__(self, root_dir: str | Path = "./evidence_store") -> None:
        self.root_dir = Path(root_dir)
        self.records_dir = self.root_dir / "records"
        self.records_dir.mkdir(parents=True, exist_ok=True)

    def _resolve_record_path(self, sha256: str) -> Path:
        if not isinstance(sha256, str) or not _SHA256_RE.match(sha256):
            raise ValueError(f"Invalid SHA-256 identifier: {sha256!r}")
        base = self.records_dir.resolve()
        target = (base / f"{sha256.lower()}.json").resolve()
        if not target.is_relative_to(base):
            raise ValueError("Path traversal outside records directory is prohibited")
        return target

    def save(self, record: AnalysisRecord) -> None:
        dest_file = self._resolve_record_path(record.sha256)
        if dest_file.is_symlink():
            raise ValueError("Refusing to overwrite symlink in repository")
        dest_file.write_text(ReportRenderer.render_json([record]), encoding="utf-8")

    def get_by_sha256(self, sha256: str) -> Optional[AnalysisRecord]:
        target_file = self._resolve_record_path(sha256)
        if not target_file.exists() or target_file.is_symlink():
            return None
        try:
            data = json.loads(target_file.read_text(encoding="utf-8"))
            if isinstance(data, list) and len(data) > 0:
                data = data[0]
            rec = AnalysisRecord(
                file_path=data.get("file_path", ""),
                file_size=data.get("file_size", 0),
                mime_type=data.get("mime_type", "application/octet-stream"),
                sha256=data.get("sha256", sha256),
                tool_version=data.get("tool_version", "2.0.0"),
                corpus_version=data.get("corpus_version", "2026.08"),
                scope_id=data.get("scope_id"),
                timestamp_utc=data.get("timestamp_utc"),
                data_stream_sha256=data.get("data_stream_sha256"),
                authenticity_verdict=data.get("authenticity_verdict"),
                not_established=data.get("not_established", []),
            )
            return rec
        except Exception:
            return None

    def list_all(self, limit: int = 100, offset: int = 0) -> List[AnalysisRecord]:
        files = sorted(self.records_dir.glob("*.json"))[offset:offset + limit]
        records = []
        for f in files:
            rec = self.get_by_sha256(f.stem)
            if rec:
                records.append(rec)
        return records

    def count(self) -> int:
        return len(list(self.records_dir.glob("*.json")))

    def delete(self, sha256: str) -> bool:
        target_file = self._resolve_record_path(sha256)
        if target_file.exists() and not target_file.is_symlink():
            target_file.unlink()
            return True
        return False
