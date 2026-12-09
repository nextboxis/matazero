"""SQLite-backed Evidence Repository implementation."""

from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from typing import List, Optional

from imgint import __version__
from imgint.core.model.finding import Confidence, Finding
from imgint.core.model.record import AnalysisRecord, Field
from imgint.core.repository.base import EvidenceRepository
from imgint.core.export.sqlite_exporter import SqliteExporter


class SqliteEvidenceRepository(EvidenceRepository):
    """Stores and queries forensic analysis records in an embedded SQLite database."""

    def __init__(self, db_path: str | Path = "./evidence_store/vault.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        SqliteExporter.export([], self.db_path)
        conn = sqlite3.connect(str(self.db_path))
        try:
            cur = conn.cursor()
            cur.execute("PRAGMA table_info(images)")
            existing_cols = {row[1] for row in cur.fetchall()}
            if "file_size" not in existing_cols:
                cur.execute("ALTER TABLE images ADD COLUMN file_size INTEGER DEFAULT 0")
            if "corpus_version" not in existing_cols:
                cur.execute("ALTER TABLE images ADD COLUMN corpus_version TEXT DEFAULT ''")
            if "tool_version" not in existing_cols:
                cur.execute("ALTER TABLE images ADD COLUMN tool_version TEXT DEFAULT ''")
            conn.commit()
        finally:
            conn.close()

    def save(self, record: AnalysisRecord) -> None:
        SqliteExporter.export([record], self.db_path)
        conn = sqlite3.connect(str(self.db_path))
        try:
            cur = conn.cursor()
            cur.execute(
                "UPDATE images SET file_size = ?, corpus_version = ?, tool_version = ? WHERE sha256 = ?",
                (record.file_size, record.corpus_version, record.tool_version, record.sha256),
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _hydrate_record(conn: sqlite3.Connection, row: tuple) -> AnalysisRecord:
        sha256, _file_name, file_path, mime_type, v_label, v_score, v_risk, v_auth, file_size, corpus_ver, tool_ver = row
        hydrated_size = int(file_size) if file_size else 0
        if hydrated_size == 0 and file_path:
            try:
                fp = Path(file_path)
                if fp.is_file():
                    hydrated_size = fp.stat().st_size
            except OSError:
                pass

        cur = conn.cursor()
        cur.execute(
            "SELECT tier, name, confidence, extractor, value_json FROM findings WHERE image_sha256 = ?",
            (sha256,),
        )
        findings: List[Finding] = []
        for f_tier, f_name, f_conf, f_ext, f_val_raw in cur.fetchall():
            try:
                parsed_val = json.loads(f_val_raw) if f_val_raw is not None else None
            except (ValueError, TypeError):
                parsed_val = f_val_raw
            try:
                conf_enum = Confidence(str(f_conf).lower())
            except ValueError:
                conf_enum = Confidence.OBSERVED
            caveat = None if conf_enum == Confidence.OBSERVED else "Hydrated from SQLite evidence repository."
            tier_int = int(f_tier) if f_tier is not None and 1 <= int(f_tier) <= 7 else 1
            findings.append(
                Finding(
                    name=str(f_name),
                    value=parsed_val,
                    tier=tier_int,
                    extractor=str(f_ext or "sqlite"),
                    confidence=conf_enum,
                    caveat=caveat,
                )
            )

        cur.execute(
            "SELECT standard, tag_id, tag_name, field_value, value_type, offset FROM metadata_fields WHERE image_sha256 = ?",
            (sha256,),
        )
        fields: List[Field] = [
            Field(
                standard=str(std or ""),
                tag_id=tag_id,
                name=str(tag_name or ""),
                value=f_val,
                raw_value=f_val,
                value_type=str(val_type or "STRING"),
                offset=off,
            )
            for std, tag_id, tag_name, f_val, val_type, off in cur.fetchall()
        ]

        verdict_dict = None
        if v_label is not None:
            verdict_dict = {
                "verdict_label": v_label,
                "confidence_score": v_score,
                "risk_level": v_risk,
                "is_authentic": (bool(v_auth) if v_auth is not None else None),
            }

        return AnalysisRecord(
            file_path=file_path or "",
            file_size=hydrated_size,
            mime_type=mime_type or "application/octet-stream",
            sha256=sha256,
            tool_version=tool_ver or __version__,
            corpus_version=corpus_ver or "unknown",
            findings=findings,
            fields=fields,
            authenticity_verdict=verdict_dict,
        )

    def get_by_sha256(self, sha256: str) -> Optional[AnalysisRecord]:
        conn = sqlite3.connect(str(self.db_path))
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT sha256, file_name, file_path, mime_type,
                       verdict_label, confidence_score, risk_level, is_authentic,
                       file_size, corpus_version, tool_version
                FROM images WHERE sha256 = ?
                """,
                (sha256,),
            )
            row = cur.fetchone()
            if not row:
                return None
            return self._hydrate_record(conn, row)
        finally:
            conn.close()

    def list_all(self, limit: int = 100, offset: int = 0) -> List[AnalysisRecord]:
        conn = sqlite3.connect(str(self.db_path))
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT sha256, file_name, file_path, mime_type,
                       verdict_label, confidence_score, risk_level, is_authentic,
                       file_size, corpus_version, tool_version
                FROM images LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
            rows = cur.fetchall()
            return [self._hydrate_record(conn, r) for r in rows]
        finally:
            conn.close()

    def count(self) -> int:
        conn = sqlite3.connect(str(self.db_path))
        try:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM images")
            val = cur.fetchone()[0]
        finally:
            conn.close()
        return val

    def delete(self, sha256: str) -> bool:
        conn = sqlite3.connect(str(self.db_path))
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM metadata_fields WHERE image_sha256 = ?", (sha256,))
            cur.execute("DELETE FROM findings WHERE image_sha256 = ?", (sha256,))
            cur.execute("DELETE FROM gps_locations WHERE image_sha256 = ?", (sha256,))
            cur.execute("DELETE FROM images WHERE sha256 = ?", (sha256,))
            deleted = cur.rowcount > 0
            conn.commit()
        finally:
            conn.close()
        return deleted
