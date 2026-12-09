"""Thread-safe SQLite WAL audit ledger with write-only FileLock and MVCC reads."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

from filelock import FileLock

from ai_security_incident_responder.ledger.jsonl_exporter import JsonlAuditExporter
from ai_security_incident_responder.models.audit import AuditEvent, AuditMetricsSnapshot
from ai_security_incident_responder.models.remediation import RemediationPlan


class AuditLedgerStore:
    """SQLite WAL persistence with per-operation FileLock on writes and MVCC reads."""

    SCHEMA_VERSION = 2

    def __init__(
        self,
        db_path: Path,
        filelock_timeout_sec: float = 10.0,
        jsonl_exporter: JsonlAuditExporter | None = None,
        wal_checkpoint_threshold_bytes: int = 50 * 1024 * 1024,
    ) -> None:
        self._db_path = db_path
        self._lock_path = Path(f"{db_path}.lock")
        self._timeout = filelock_timeout_sec
        self._jsonl_exporter = jsonl_exporter
        self._wal_checkpoint_threshold_bytes = wal_checkpoint_threshold_bytes
        self._metrics_lock = threading.Lock()
        self._total_alerts_triaged = 0
        self._quarantined_actions = 0
        self._hitl_gated_plans = 0
        self._containment_receipts = 0
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()
        self._hydrate_metrics()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _write_lock(self) -> FileLock:
        return FileLock(str(self._lock_path), timeout=self._timeout)

    def _initialize_schema(self) -> None:
        with self._write_lock():
            conn = self._connect()
            try:
                version = int(conn.execute("PRAGMA user_version;").fetchone()[0])
                if version < 1:
                    with conn:
                        conn.execute(
                            """
                            CREATE TABLE remediation_plans (
                                plan_id TEXT PRIMARY KEY,
                                tenant_id TEXT NOT NULL,
                                alert_id TEXT NOT NULL,
                                issued_at TEXT NOT NULL,
                                expires_at TEXT NOT NULL,
                                payload_json TEXT NOT NULL
                            );
                            """
                        )
                        conn.execute(
                            """
                            CREATE TABLE audit_events (
                                event_id TEXT PRIMARY KEY,
                                plan_id TEXT NOT NULL,
                                tenant_id TEXT NOT NULL,
                                event_type TEXT NOT NULL,
                                action_type TEXT NOT NULL,
                                risk_tier TEXT NOT NULL,
                                quarantined INTEGER NOT NULL,
                                quarantine_reason TEXT,
                                actor TEXT NOT NULL,
                                recorded_at TEXT NOT NULL,
                                details_json TEXT NOT NULL
                            );
                            """
                        )
                        conn.execute(
                            """
                            CREATE TABLE tenant_memories (
                                memory_id TEXT PRIMARY KEY,
                                tenant_id TEXT NOT NULL,
                                entity_key TEXT NOT NULL,
                                summary TEXT NOT NULL,
                                created_at TEXT NOT NULL,
                                expires_at TEXT NOT NULL
                            );
                            """
                        )
                        conn.execute("PRAGMA user_version = 1;")
                if version < 2:
                    with conn:
                        conn.execute(
                            """
                            CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_time
                            ON audit_events(tenant_id, recorded_at DESC);
                            """
                        )
                        conn.execute(
                            """
                            CREATE INDEX IF NOT EXISTS idx_tenant_memories_lookup
                            ON tenant_memories(tenant_id, entity_key, expires_at);
                            """
                        )
                        conn.execute("PRAGMA user_version = 2;")
            finally:
                conn.close()

    def _hydrate_metrics(self) -> None:
        """Load initial audit counters via MVCC read (bypasses FileLock)."""
        conn = self._connect()
        try:
            plans_count = int(conn.execute("SELECT COUNT(*) FROM remediation_plans;").fetchone()[0])
            quarantined_count = int(
                conn.execute("SELECT COUNT(*) FROM audit_events WHERE quarantined = 1;").fetchone()[
                    0
                ]
            )
            hitl_count = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM audit_events
                    WHERE risk_tier IN ('RED', 'QUARANTINE') OR event_type = 'HITL_GATED';
                    """
                ).fetchone()[0]
            )
            receipt_count = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM audit_events
                    WHERE event_type IN ('CONTAINMENT_EXECUTED', 'CONTAINMENT_RECEIPT');
                    """
                ).fetchone()[0]
            )
        finally:
            conn.close()

        with self._metrics_lock:
            self._total_alerts_triaged = plans_count
            self._quarantined_actions = quarantined_count
            self._hitl_gated_plans = hitl_count
            self._containment_receipts = receipt_count

    def get_metrics(self) -> AuditMetricsSnapshot:
        """Return a thread-safe immutable snapshot of accumulated ledger metrics."""
        with self._metrics_lock:
            return AuditMetricsSnapshot(
                total_alerts_triaged=self._total_alerts_triaged,
                quarantined_actions=self._quarantined_actions,
                hitl_gated_plans=self._hitl_gated_plans,
                containment_receipts=self._containment_receipts,
            )

    def get_schema_version(self) -> int:
        """Return SQLite PRAGMA user_version via MVCC read (bypasses FileLock)."""
        conn = self._connect()
        try:
            return int(conn.execute("PRAGMA user_version;").fetchone()[0])
        finally:
            conn.close()

    def save_plan(self, plan: RemediationPlan) -> RemediationPlan:
        """Persist signed plan idempotently; return existing cached plan on duplicate plan_id."""
        with self._write_lock():
            conn = self._connect()
            try:
                existing = conn.execute(
                    "SELECT payload_json FROM remediation_plans WHERE plan_id = ?;",
                    (plan.plan_id,),
                ).fetchone()
                if existing is not None:
                    return RemediationPlan.model_validate_json(str(existing["payload_json"]))
                with conn:
                    conn.execute(
                        """
                        INSERT INTO remediation_plans (
                            plan_id, tenant_id, alert_id, issued_at, expires_at, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        (
                            plan.plan_id,
                            plan.tenant_id,
                            plan.alert_id,
                            plan.issued_at.isoformat(),
                            plan.expires_at.isoformat(),
                            plan.model_dump_json(),
                        ),
                    )
                with self._metrics_lock:
                    self._total_alerts_triaged += 1
                return plan
            finally:
                conn.close()

    async def save_plan_async(self, plan: RemediationPlan) -> RemediationPlan:
        """Offload synchronous FileLock write to worker thread."""
        return await asyncio.to_thread(self.save_plan, plan)

    def append_event(self, event: AuditEvent) -> None:
        """Append immutable audit event under write-only FileLock."""
        with self._write_lock():
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO audit_events (
                            event_id, plan_id, tenant_id, event_type, action_type,
                            risk_tier, quarantined, quarantine_reason, actor,
                            recorded_at, details_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            event.event_id,
                            event.plan_id,
                            event.tenant_id,
                            event.event_type,
                            event.action_type,
                            event.risk_tier,
                            1 if event.quarantined else 0,
                            event.quarantine_reason,
                            event.actor,
                            event.recorded_at.isoformat(),
                            json.dumps(event.details, sort_keys=True, ensure_ascii=False),
                        ),
                    )
            finally:
                conn.close()
        with self._metrics_lock:
            if event.event_type == "ALERT_TRIAGED":
                self._total_alerts_triaged += 1
            if event.quarantined:
                self._quarantined_actions += 1
            if event.risk_tier in ("RED", "QUARANTINE") or event.event_type == "HITL_GATED":
                self._hitl_gated_plans += 1
            if event.event_type in ("CONTAINMENT_EXECUTED", "CONTAINMENT_RECEIPT"):
                self._containment_receipts += 1
        if self._jsonl_exporter is not None:
            self._jsonl_exporter.export_event(event)
        self.maybe_checkpoint_wal()

    async def append_event_async(self, event: AuditEvent) -> None:
        """Offload synchronous FileLock event append to worker thread."""
        await asyncio.to_thread(self.append_event, event)

    def get_plan(self, plan_id: str) -> RemediationPlan | None:
        """Read plan via SQLite WAL MVCC (bypasses FileLock)."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT payload_json FROM remediation_plans WHERE plan_id = ?;",
                (plan_id,),
            ).fetchone()
            if row is None:
                return None
            return RemediationPlan.model_validate_json(str(row["payload_json"]))
        finally:
            conn.close()

    def list_events(self, tenant_id: str, limit: int = 50) -> list[AuditEvent]:
        """Read recent tenant audit events via SQLite WAL MVCC (bypasses FileLock)."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT event_id, plan_id, tenant_id, event_type, action_type,
                       risk_tier, quarantined, quarantine_reason, actor,
                       recorded_at, details_json
                FROM audit_events
                WHERE tenant_id = ?
                ORDER BY recorded_at DESC
                LIMIT ?;
                """,
                (tenant_id, max(1, min(limit, 500))),
            ).fetchall()
            return [
                AuditEvent(
                    event_id=str(row["event_id"]),
                    plan_id=str(row["plan_id"]),
                    tenant_id=str(row["tenant_id"]),
                    event_type=str(row["event_type"]),
                    action_type=row["action_type"],
                    risk_tier=row["risk_tier"],
                    quarantined=bool(row["quarantined"]),
                    quarantine_reason=row["quarantine_reason"],
                    actor=str(row["actor"]),
                    recorded_at=datetime.fromisoformat(str(row["recorded_at"])).astimezone(UTC),
                    details=json.loads(str(row["details_json"])),
                )
                for row in rows
            ]
        finally:
            conn.close()

    def checkpoint_wal(self, mode: str = "PASSIVE") -> None:
        """Run WAL checkpoint under write lock."""
        safe_mode = "TRUNCATE" if mode.upper() == "TRUNCATE" else "PASSIVE"
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute(f"PRAGMA wal_checkpoint({safe_mode});")
            finally:
                conn.close()

    async def checkpoint_wal_async(self, mode: str = "PASSIVE") -> None:
        """Offload WAL checkpoint to worker thread."""
        await asyncio.to_thread(self.checkpoint_wal, mode)

    def maybe_checkpoint_wal(self) -> str | None:
        """Run TRUNCATE checkpoint if *.db-wal exceeds configured threshold."""
        wal_path = Path(f"{self._db_path}-wal")
        if wal_path.exists() and wal_path.stat().st_size >= self._wal_checkpoint_threshold_bytes:
            self.checkpoint_wal("TRUNCATE")
            return "TRUNCATE"
        return None

    def shutdown(self) -> None:
        """Flush WAL via TRUNCATE checkpoint on clean shutdown."""
        self.checkpoint_wal("TRUNCATE")
