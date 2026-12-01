"""Append-only JSON-lines audit records with tamper-evident SHA-256 hash chain."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def compute_record_hash(payload: dict[str, Any], prev_hash: str) -> str:
    """Compute deterministic SHA-256 hash over (prev_hash + canonical JSON payload without record_hash)."""
    canonical_body = {
        k: v for k, v in payload.items() if k not in {"record_hash", "prev_hash"}
    }
    serialized = json.dumps(canonical_body, sort_keys=True, ensure_ascii=False, default=str)
    digest_input = f"{prev_hash}|{serialized}".encode("utf-8")
    return hashlib.sha256(digest_input).hexdigest()


class AuditLogger:
    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)

    def _get_last_hash(self) -> str:
        """Read the last valid record_hash from the audit file, or return GENESIS_HASH."""
        if not self._path.exists():
            return GENESIS_HASH
        try:
            lines = self._path.read_text(encoding="utf-8").splitlines()
            for line in reversed(lines):
                cleaned = line.strip()
                if not cleaned:
                    continue
                rec = json.loads(cleaned)
                if isinstance(rec, dict) and isinstance(rec.get("record_hash"), str):
                    return rec["record_hash"]
                break
        except (OSError, json.JSONDecodeError):
            pass
        return GENESIS_HASH

    def record(self, event: str, **details: Any) -> dict[str, Any]:
        prev_hash = self._get_last_hash()
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **details,
            "prev_hash": prev_hash,
        }
        record["record_hash"] = compute_record_hash(record, prev_hash)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record, sort_keys=True, ensure_ascii=False, default=str) + "\n")
        return record

    def verify_chain(self) -> tuple[bool, int, str]:
        """Verify the cryptographic SHA-256 hash chain across all chained records in the audit log.

        Returns:
            (is_valid, verified_records_count, message)
        """
        if not self._path.exists():
            return True, 0, "Audit log file does not exist yet (0 records)"
        try:
            lines = self._path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            return False, 0, f"Could not read audit log: {exc}"

        expected_prev = GENESIS_HASH
        chained_count = 0
        for line_no, line in enumerate(lines, 1):
            cleaned = line.strip()
            if not cleaned:
                continue
            try:
                rec = json.loads(cleaned)
            except json.JSONDecodeError:
                return False, chained_count, f"Corrupted JSON at line {line_no}"
            if not isinstance(rec, dict):
                return False, chained_count, f"Invalid record format at line {line_no}"
            # Legacy records written before hash-chaining was enabled are skipped gracefully
            if "record_hash" not in rec or "prev_hash" not in rec:
                expected_prev = GENESIS_HASH
                continue
            actual_prev = str(rec.get("prev_hash") or "")
            actual_hash = str(rec.get("record_hash") or "")
            if actual_prev != expected_prev:
                return (
                    False,
                    chained_count,
                    f"Hash chain broken at line {line_no}: expected prev_hash={expected_prev[:12]}..., got {actual_prev[:12]}...",
                )
            recomputed = compute_record_hash(rec, actual_prev)
            if actual_hash != recomputed:
                return (
                    False,
                    chained_count,
                    f"Record tampered at line {line_no}: expected record_hash={recomputed[:12]}..., got {actual_hash[:12]}...",
                )
            expected_prev = actual_hash
            chained_count += 1

        return True, chained_count, f"SHA-256 Audit Hash Chain verified ({chained_count} chained records intact)"
