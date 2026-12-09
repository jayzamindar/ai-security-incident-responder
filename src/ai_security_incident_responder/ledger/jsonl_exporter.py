"""Structured JSONL audit log exporter with daily rotation and retention pruning."""

from __future__ import annotations

import re
import threading
from datetime import UTC, date, datetime
from pathlib import Path

from ai_security_incident_responder.models.audit import AuditEvent

_LOG_FILENAME_RE = re.compile(r"^audit-(\d{4}-\d{2}-\d{2})(?:\.(\d+))?\.jsonl$")


class JsonlAuditExporter:
    """Export AuditEvent records to daily-rotated UTF-8 JSONL files with retention pruning."""

    def __init__(
        self,
        audit_log_dir: Path,
        *,
        max_file_bytes: int = 50 * 1024 * 1024,
        max_retention_days: int = 30,
        max_total_bytes: int = 500 * 1024 * 1024,
    ) -> None:
        self._audit_log_dir = audit_log_dir
        self._max_file_bytes = max(1, max_file_bytes)
        self._max_retention_days = max(0, max_retention_days)
        self._max_total_bytes = max(1, max_total_bytes)
        self._lock = threading.Lock()

    def _resolve_target_file(self, date_str: str, incoming_bytes: int) -> Path:
        """Select active daily JSONL file, rotating when adding incoming_bytes exceeds ceiling."""
        base = self._audit_log_dir / f"audit-{date_str}.jsonl"
        if not base.exists():
            return base
        base_size = base.stat().st_size
        if base_size == 0 or (base_size + incoming_bytes) <= self._max_file_bytes:
            return base

        seq = 1
        while True:
            candidate = self._audit_log_dir / f"audit-{date_str}.{seq}.jsonl"
            if not candidate.exists():
                return candidate
            cand_size = candidate.stat().st_size
            if cand_size == 0 or (cand_size + incoming_bytes) <= self._max_file_bytes:
                return candidate
            seq += 1

    def export_event(self, event: AuditEvent, now: datetime | None = None) -> Path:
        """Append a single AuditEvent as UTF-8 JSONL and enforce retention/size pruning."""
        ref_now = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
        event_date_str = event.recorded_at.astimezone(UTC).strftime("%Y-%m-%d")
        line = event.model_dump_json() + "\n"
        incoming_bytes = len(line.encode("utf-8"))

        with self._lock:
            self._audit_log_dir.mkdir(parents=True, exist_ok=True)
            target = self._resolve_target_file(event_date_str, incoming_bytes)
            with target.open("a", encoding="utf-8") as handle:
                handle.write(line)
            self._prune_unlocked(now=ref_now, protected_path=target)
            return target

    def prune_logs(self, now: datetime | None = None) -> list[Path]:
        """Prune expired and over-quota JSONL audit files."""
        ref_now = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
        with self._lock:
            if not self._audit_log_dir.exists():
                return []
            return self._prune_unlocked(now=ref_now)

    def _prune_unlocked(
        self,
        *,
        now: datetime,
        protected_path: Path | None = None,
    ) -> list[Path]:
        """Delete files older than max_retention_days and enforce cumulative size cap."""
        removed: list[Path] = []
        retained: list[tuple[date, int, Path, int]] = []
        current_date = now.astimezone(UTC).date()

        for path in sorted(self._audit_log_dir.glob("audit-*.jsonl")):
            match = _LOG_FILENAME_RE.match(path.name)
            if match is None:
                continue
            file_date = date.fromisoformat(match.group(1))
            seq_num = int(match.group(2)) if match.group(2) is not None else 0
            age_days = (current_date - file_date).days
            if age_days > self._max_retention_days and path != protected_path:
                path.unlink(missing_ok=True)
                removed.append(path)
                continue
            retained.append((file_date, seq_num, path, path.stat().st_size))

        retained.sort(key=lambda item: (item[0], item[1], item[2].name))
        total_size = sum(item[3] for item in retained)

        for _, _, path, size in retained:
            if total_size <= self._max_total_bytes:
                break
            if path == protected_path:
                continue
            path.unlink(missing_ok=True)
            removed.append(path)
            total_size -= size

        return removed

    def read_events(self, date_str: str | None = None) -> list[AuditEvent]:
        """Read and validate exported AuditEvent records from JSONL files."""
        with self._lock:
            if not self._audit_log_dir.exists():
                return []
            pattern = f"audit-{date_str}*.jsonl" if date_str is not None else "audit-*.jsonl"
            events: list[AuditEvent] = []
            for path in sorted(self._audit_log_dir.glob(pattern)):
                with path.open("r", encoding="utf-8") as handle:
                    for raw_line in handle:
                        stripped = raw_line.strip()
                        if stripped:
                            events.append(AuditEvent.model_validate_json(stripped))
            return events
