"""Append-only hash-chained audit logging per SRD GR-2.4 - GR-2.7."""

from __future__ import annotations
from contextlib import contextmanager
import getpass
import hashlib
import hmac
import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class AuditEntry:
    entry_index: int
    timestamp_utc: str
    operator: str
    scope_id: str
    action: str
    outcome: str
    previous_hash: str
    target_hash: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    entry_hash: str = ""

    def compute_hash(self, secret_key: Optional[str] = None) -> str:
        payload = {
            "entry_index": self.entry_index,
            "timestamp_utc": self.timestamp_utc,
            "operator": self.operator,
            "scope_id": self.scope_id,
            "action": self.action,
            "outcome": self.outcome,
            "previous_hash": self.previous_hash,
            "target_hash": self.target_hash,
            "details": self.details,
        }
        canonical_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        if secret_key:
            return hmac.new(secret_key.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()
        return hashlib.sha256(canonical_bytes).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entry_index": self.entry_index,
            "timestamp_utc": self.timestamp_utc,
            "operator": self.operator,
            "scope_id": self.scope_id,
            "action": self.action,
            "target_hash": self.target_hash,
            "details": self.details,
            "outcome": self.outcome,
            "previous_hash": self.previous_hash,
            "entry_hash": self.entry_hash,
        }


class AuditLogger:
    """Manages the append-only hash-chained audit log."""

    GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

    def __init__(self, log_path: str | Path, scope_id: str = "UNSCOPED", secret_key: Optional[str] = None):
        self.log_path = Path(log_path)
        if self.log_path.is_symlink():
            raise ValueError(f"Audit log path cannot be a symlink: {self.log_path}")
        self.scope_id = scope_id
        self._secret_key: Optional[str] = (
            (secret_key or None)
            if secret_key is not None
            else (os.environ.get("MATAZERO_AUDIT_SECRET") or None)
        )
        self._lock = threading.RLock()
        try:
            self.operator = getpass.getuser()
        except Exception as e:
            logger.warning("Could not determine current user via getpass: %s; falling back to 'analyst'", e)
            self.operator = "analyst"
        self._last_hash = self.GENESIS_HASH
        self._last_index = -1
        self._init_chain()

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        """Cross-process advisory file lock around audit tail refresh and append."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.log_path.with_name(self.log_path.name + ".lock")
        if lock_path.is_symlink():
            raise ValueError(f"Audit lock path cannot be a symlink: {lock_path}")
        f = open(lock_path, "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                f.seek(0, os.SEEK_END)
                if f.tell() == 0:
                    f.write(b"\x00")
                    f.flush()
                deadline = time.monotonic() + 10.0
                while True:
                    f.seek(0)
                    try:
                        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out acquiring audit log lock: {lock_path}")
                        time.sleep(0.005)
            else:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if os.name == "nt":
                    import msvcrt
                    f.seek(0)
                    try:
                        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
                else:
                    import fcntl
                    try:
                        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
        finally:
            f.close()

    def _refresh_tail(self) -> None:
        """Reloads the latest entry hash and index from disk (caller must hold locks)."""
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            self._last_hash = self.GENESIS_HASH
            self._last_index = -1
            return

        last_line = ""
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if stripped:
                    last_line = stripped

        if not last_line:
            self._last_hash = self.GENESIS_HASH
            self._last_index = -1
            return

        try:
            data = json.loads(last_line)
            if not isinstance(data, dict) or "entry_hash" not in data or "entry_index" not in data:
                raise ValueError("Missing required 'entry_hash' or 'entry_index' in audit log tail")
            self._last_hash = str(data["entry_hash"])
            self._last_index = int(data["entry_index"])
        except Exception as e:
            raise ValueError(f"Corrupt audit log tail JSON in {self.log_path}: {e}") from e

    def _init_chain(self) -> None:
        with self._lock:
            with self._file_lock():
                if self.log_path.exists() and self.log_path.stat().st_size > 0:
                    is_valid, broken_idx, msg = verify_audit_chain(self.log_path, secret_key=self._secret_key)
                    if not is_valid:
                        raise ValueError(f"Existing audit log failed integrity verification at entry {broken_idx}: {msg}")
                    self._refresh_tail()

    def log(
        self,
        action: str,
        outcome: str = "SUCCESS",
        target_hash: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditEntry:
        with self._lock:
            with self._file_lock():
                if self.log_path.is_symlink():
                    raise ValueError(f"Audit log path cannot be a symlink: {self.log_path}")
                self._refresh_tail()

                new_index = self._last_index + 1
                now_utc = datetime.now(timezone.utc).isoformat()
                entry = AuditEntry(
                    entry_index=new_index,
                    timestamp_utc=now_utc,
                    operator=self.operator,
                    scope_id=self.scope_id,
                    action=action,
                    outcome=outcome,
                    previous_hash=self._last_hash,
                    target_hash=target_hash,
                    details=details or {},
                )
                entry.entry_hash = entry.compute_hash(secret_key=self._secret_key)

                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry.to_dict()) + "\n")
                    f.flush()
                    try:
                        os.fsync(f.fileno())
                    except OSError:
                        pass

                self._last_hash = entry.entry_hash
                self._last_index = new_index
                return entry


def verify_audit_chain(log_path: str | Path, secret_key: Optional[str] = None) -> Tuple[bool, Optional[int], str]:
    """Verifies the cryptographic integrity of an audit log.

    Returns:
        (is_valid, first_broken_index, message)
    """
    p = Path(log_path)
    if not p.exists():
        return False, None, f"Audit log does not exist: {p}"

    effective_key: Optional[str] = (
        (secret_key or None)
        if secret_key is not None
        else (os.environ.get("MATAZERO_AUDIT_SECRET") or None)
    )
    expected_prev = AuditLogger.GENESIS_HASH
    index = 0

    with open(p, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except Exception as e:
                return False, index, f"Malformed JSON on line {line_num}: {e}"

            entry = AuditEntry(
                entry_index=data.get("entry_index", -1),
                timestamp_utc=data.get("timestamp_utc", ""),
                operator=data.get("operator", ""),
                scope_id=data.get("scope_id", ""),
                action=data.get("action", ""),
                outcome=data.get("outcome", ""),
                previous_hash=data.get("previous_hash", ""),
                target_hash=data.get("target_hash"),
                details=data.get("details", {}),
                entry_hash=data.get("entry_hash", ""),
            )

            if entry.entry_index != index:
                return False, index, f"Index mismatch at line {line_num}: expected {index}, got {entry.entry_index}"

            if not hmac.compare_digest(str(entry.previous_hash), expected_prev):
                return False, index, (
                    f"Broken hash chain at entry {index} (line {line_num}): "
                    f"expected previous {expected_prev}, got {entry.previous_hash}"
                )

            computed = entry.compute_hash(secret_key=effective_key)
            if not hmac.compare_digest(str(entry.entry_hash), computed):
                return False, index, (
                    f"Tampered entry content at entry {index} (line {line_num}): "
                    f"stored hash {entry.entry_hash} != computed hash {computed}"
                )

            expected_prev = entry.entry_hash
            index += 1

    if index == 0:
        return False, 0, "Audit log is empty or truncated (no valid genesis entry)."

    return True, None, f"Audit chain verified successfully ({index} entries)."
