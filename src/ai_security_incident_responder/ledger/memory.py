"""Tenant-isolated cross-session long-term memory service."""

from __future__ import annotations

import asyncio
import unicodedata
from datetime import UTC, datetime, timedelta

from ai_security_incident_responder.guardrails.redaction import (
    normalize_identifier,
    redact_emails,
)
from ai_security_incident_responder.ledger.store import AuditLedgerStore
from ai_security_incident_responder.models.audit import MemoryRecord
from ai_security_incident_responder.reasoner.prompt_compiler import (
    sanitize_prompt_text,
    wrap_untrusted_telemetry,
)


class MemoryService:
    """Tenant-partitioned long-term memory with PII redaction and TTL decay."""

    def __init__(self, store: AuditLedgerStore, ttl_days: int = 90) -> None:
        self._store = store
        self._ttl_days = ttl_days

    def store_memory(
        self,
        *,
        memory_id: str,
        tenant_id: str,
        entity_key: str,
        summary: str,
        now: datetime | None = None,
    ) -> MemoryRecord:
        """Sanitize, redact PII, normalize entity_key, and persist tenant memory."""
        created_at = now if now is not None else datetime.now(UTC)
        expires_at = created_at + timedelta(days=self._ttl_days)
        clean_entity = normalize_identifier(entity_key)
        normalized_summary = unicodedata.normalize("NFKC", summary)
        clean_summary = sanitize_prompt_text(redact_emails(normalized_summary))
        record = MemoryRecord(
            memory_id=memory_id,
            tenant_id=tenant_id,
            entity_key=clean_entity,
            summary=clean_summary,
            created_at=created_at,
            expires_at=expires_at,
        )
        with self._store._write_lock():
            conn = self._store._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO tenant_memories (
                            memory_id, tenant_id, entity_key, summary, created_at, expires_at
                        ) VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        (
                            record.memory_id,
                            record.tenant_id,
                            record.entity_key,
                            record.summary,
                            record.created_at.isoformat(),
                            record.expires_at.isoformat(),
                        ),
                    )
            finally:
                conn.close()
        return record

    async def store_memory_async(
        self,
        *,
        memory_id: str,
        tenant_id: str,
        entity_key: str,
        summary: str,
    ) -> MemoryRecord:
        """Offload memory write to worker thread."""
        return await asyncio.to_thread(
            self.store_memory,
            memory_id=memory_id,
            tenant_id=tenant_id,
            entity_key=entity_key,
            summary=summary,
        )

    def recall_tenant_memory(
        self,
        *,
        tenant_id: str,
        entity_key: str | None = None,
        top_k: int = 5,
        max_tokens: int = 1500,
        now: datetime | None = None,
    ) -> list[str]:
        """Recall active tenant memories wrapped in <untrusted_telemetry_data> (< 1500 tokens)."""
        check_time = (now if now is not None else datetime.now(UTC)).isoformat()
        bounded_k = max(1, min(top_k, 5))
        token_ceiling = max(1, min(max_tokens, 1500))
        conn = self._store._connect()
        try:
            if entity_key is not None:
                norm_key = normalize_identifier(entity_key)
                rows = conn.execute(
                    """
                    SELECT summary FROM tenant_memories
                    WHERE tenant_id = ? AND entity_key = ? AND expires_at > ?
                    ORDER BY created_at DESC
                    LIMIT ?;
                    """,
                    (tenant_id, norm_key, check_time, bounded_k),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT summary FROM tenant_memories
                    WHERE tenant_id = ? AND expires_at > ?
                    ORDER BY created_at DESC
                    LIMIT ?;
                    """,
                    (tenant_id, check_time, bounded_k),
                ).fetchall()
            recalled: list[str] = []
            used_tokens = 0
            for row in rows:
                wrapped = wrap_untrusted_telemetry(str(row["summary"]))
                est_tokens = max(1, (len(wrapped) + 3) // 4)
                if used_tokens + est_tokens >= token_ceiling:
                    break
                recalled.append(wrapped)
                used_tokens += est_tokens
            return recalled
        finally:
            conn.close()

    def prune_expired(self, now: datetime | None = None) -> int:
        """Delete expired memory records under write-only FileLock."""
        cutoff = (now if now is not None else datetime.now(UTC)).isoformat()
        with self._store._write_lock():
            conn = self._store._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        "DELETE FROM tenant_memories WHERE expires_at <= ?;",
                        (cutoff,),
                    )
                    return int(cursor.rowcount)
            finally:
                conn.close()

    def count_tenant_memories(self, tenant_id: str) -> int:
        """Count stored memories for a tenant via MVCC read (bypasses FileLock)."""
        conn = self._store._connect()
        try:
            row = conn.execute(
                "SELECT COUNT(*) FROM tenant_memories WHERE tenant_id = ?;",
                (tenant_id,),
            ).fetchone()
            return int(row[0])
        finally:
            conn.close()
