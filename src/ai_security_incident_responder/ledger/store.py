"""Thread-safe SQLite WAL audit ledger with write-only FileLock and MVCC reads."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from filelock import FileLock

from ai_security_incident_responder.models.audit import AuditEvent
from ai_security_incident_responder.models.remediation import RemediationPlan


class AuditLedgerStore:
    """SQLite WAL persistence with per-operation FileLock on writes and MVCC reads."""

    SCHEMA_VERSION = 1

    def __init__(self, db_path: Path, filelock_timeout_sec: float = 10.0) -> None:
        self._db_path = db_path
        self._lock_path = Path(f"{db_path}.lock")
        self._timeout = filelock_timeout_sec
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()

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
