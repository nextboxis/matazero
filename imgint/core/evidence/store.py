"""Immutable Evidence Store and Custody Verification per SRD GR-2.1 - GR-2.8."""

from __future__ import annotations
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from imgint import __version__

logger = logging.getLogger(__name__)


class EvidenceCustodyError(Exception):
    """Raised when an evidence file hash changes or chain of custody is violated (Exit 7)."""
    pass


@dataclass
class IngestedEvidence:
    original_source_path: str
    stored_original_path: str
    working_copy_path: str
    sha256: str
    file_size: int
    ingest_timestamp_utc: str
    verified: bool = False


class EvidenceStore:
    """Manages immutable evidence files, working copies, and hash verification."""

    def __init__(self, root_dir: str | Path):
        self.root_dir = Path(root_dir)
        self.originals_dir = self.root_dir / "originals"
        self.working_dir = self.root_dir / "working"
        self.manifest_path = self.root_dir / "manifest.json"
        self.items: Dict[str, IngestedEvidence] = {}
        self._lock = threading.RLock()
        self._init_store()

    def _init_store(self) -> None:
        self.originals_dir.mkdir(parents=True, exist_ok=True)
        self.working_dir.mkdir(parents=True, exist_ok=True)
        originals_resolved = self.originals_dir.resolve()
        if self.manifest_path.exists():
            if self.manifest_path.is_symlink():
                raise EvidenceCustodyError(f"Symlink detected for manifest path: {self.manifest_path}")
            try:
                with open(self.manifest_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if not isinstance(data, dict) or not isinstance(data.get("items", []), list):
                    raise ValueError("Invalid manifest structure")
                for item in data.get("items", []):
                    ev = IngestedEvidence(**item)
                    orig_p = Path(ev.stored_original_path)
                    if orig_p.is_symlink():
                        raise EvidenceCustodyError(
                            f"Manifest references symlink original path: {orig_p}"
                        )
                    if not orig_p.resolve().is_relative_to(originals_resolved):
                        raise EvidenceCustodyError(
                            f"Manifest stored_original_path escapes originals directory: {orig_p}"
                        )
                    self.items[ev.sha256] = ev
            except EvidenceCustodyError:
                raise
            except Exception as e:
                raise EvidenceCustodyError(
                    f"Corrupt evidence store manifest at {self.manifest_path}: {e}"
                ) from e

    @staticmethod
    def _set_readonly_owner(path: Path) -> None:
        try:
            mode = stat.S_IREAD if os.name == "nt" else 0o400
            path.chmod(mode)
        except Exception as e:
            logger.debug("Could not set read-only permissions on %s: %s", path, e)

    @staticmethod
    def _set_readwrite_owner(path: Path) -> None:
        try:
            mode = (stat.S_IREAD | stat.S_IWRITE) if os.name == "nt" else 0o600
            path.chmod(mode)
        except Exception as e:
            logger.debug("Could not set read-write permissions on %s: %s", path, e)

    @staticmethod
    def compute_sha256(file_path: str | Path) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()

    def ingest(self, source_path: str | Path) -> IngestedEvidence:
        src = Path(source_path).resolve()
        if not src.exists():
            raise FileNotFoundError(f"Evidence file does not exist: {src}")
        if not src.is_file():
            raise ValueError(f"Evidence source is not a regular file: {src}")

        clean_suffix = re.sub(r"[^A-Za-z0-9.]", "", src.suffix or "")[:10]
        ext = clean_suffix if (clean_suffix.startswith(".") and len(clean_suffix) > 1) else ".bin"
        now_utc = datetime.now(timezone.utc).isoformat()

        with self._lock:
            originals_resolved = self.originals_dir.resolve()
            working_resolved = self.working_dir.resolve()

            tmp_fd, tmp_name = tempfile.mkstemp(
                prefix=".ingest_", suffix=".tmp", dir=str(self.originals_dir)
            )
            tmp_path = Path(tmp_name)
            hasher = hashlib.sha256()
            file_size = 0
            try:
                with os.fdopen(tmp_fd, "wb") as wf:
                    with open(src, "rb") as rf:
                        while chunk := rf.read(65536):
                            wf.write(chunk)
                            hasher.update(chunk)
                            file_size += len(chunk)
                    wf.flush()
                    os.fsync(wf.fileno())
            except Exception:
                try:
                    tmp_path.unlink(missing_ok=True)
                except Exception:
                    pass
                raise

            file_hash = hasher.hexdigest()
            dest_original = self.originals_dir / f"{file_hash}{ext}"
            dest_working = self.working_dir / f"{file_hash}{ext}"
            if dest_original.is_symlink() or dest_working.is_symlink():
                tmp_path.unlink(missing_ok=True)
                raise EvidenceCustodyError("Symlink detected inside evidence store vault")
            if (
                not dest_original.resolve().is_relative_to(originals_resolved)
                or not dest_working.resolve().is_relative_to(working_resolved)
            ):
                tmp_path.unlink(missing_ok=True)
                raise EvidenceCustodyError("Destination path escapes evidence store vault")

            if not dest_original.exists():
                os.replace(tmp_path, dest_original)
                self._set_readonly_owner(dest_original)
            else:
                tmp_path.unlink(missing_ok=True)
                existing_hash = self.compute_sha256(dest_original)
                if existing_hash != file_hash:
                    raise EvidenceCustodyError(
                        f"CRITICAL CUSTODY BREACH: Existing stored original {dest_original} was modified! "
                        f"Expected hash {file_hash}, but found {existing_hash}."
                    )

            if dest_working.exists():
                self._set_readwrite_owner(dest_working)
            w_tmp_fd, w_tmp_name = tempfile.mkstemp(
                prefix=".work_", suffix=".tmp", dir=str(self.working_dir)
            )
            w_tmp_path = Path(w_tmp_name)
            try:
                with os.fdopen(w_tmp_fd, "wb") as wf:
                    with open(dest_original, "rb") as rf:
                        shutil.copyfileobj(rf, wf, length=65536)
                    wf.flush()
                os.replace(w_tmp_path, dest_working)
                self._set_readwrite_owner(dest_working)
            except Exception:
                try:
                    w_tmp_path.unlink(missing_ok=True)
                except Exception:
                    pass
                raise

            ev = IngestedEvidence(
                original_source_path=str(src),
                stored_original_path=str(dest_original),
                working_copy_path=str(dest_working),
                sha256=file_hash,
                file_size=file_size,
                ingest_timestamp_utc=now_utc,
                verified=True,
            )
            self.items[file_hash] = ev
            self._save_manifest()
            return ev

    def verify_all_originals(self) -> None:
        """GR-2.3: Re-verifies all original file hashes. Raises EvidenceCustodyError on mismatch."""
        originals_resolved = self.originals_dir.resolve()
        with self._lock:
            items_snapshot = list(self.items.items())
        for file_hash, ev in items_snapshot:
            orig_path = Path(ev.stored_original_path)
            if orig_path.is_symlink() or not orig_path.resolve().is_relative_to(originals_resolved):
                raise EvidenceCustodyError(
                    f"Evidence custody failure: stored original path escapes vault or is symlink: {orig_path}"
                )
            if not orig_path.exists():
                raise EvidenceCustodyError(
                    f"Evidence custody failure: original file missing: {orig_path}"
                )
            recomputed = self.compute_sha256(orig_path)
            if recomputed != file_hash:
                raise EvidenceCustodyError(
                    f"CRITICAL CUSTODY BREACH: Original file {orig_path} was modified! "
                    f"Expected hash {file_hash}, but found {recomputed}."
                )

    def _save_manifest(self) -> None:
        with self._lock:
            if self.manifest_path.is_symlink():
                raise EvidenceCustodyError(f"Symlink detected for manifest path: {self.manifest_path}")
            manifest_data = {
                "version": __version__,
                "updated_utc": datetime.now(timezone.utc).isoformat(),
                "items": [
                    {
                        "original_source_path": ev.original_source_path,
                        "stored_original_path": ev.stored_original_path,
                        "working_copy_path": ev.working_copy_path,
                        "sha256": ev.sha256,
                        "file_size": ev.file_size,
                        "ingest_timestamp_utc": ev.ingest_timestamp_utc,
                        "verified": ev.verified,
                    }
                    for ev in self.items.values()
                ],
            }
            tmp_fd, tmp_name = tempfile.mkstemp(
                prefix=".manifest_", suffix=".tmp", dir=str(self.root_dir)
            )
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
                    json.dump(manifest_data, f, indent=2)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, self.manifest_path)
                self._set_readwrite_owner(self.manifest_path)
            except Exception:
                try:
                    tmp_path.unlink(missing_ok=True)
                except Exception:
                    pass
                raise
