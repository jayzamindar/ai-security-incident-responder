"""OpenTelemetry observability helpers and access-log secret filter."""

from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.trace import Span, Status, StatusCode
from opentelemetry.util.types import Attributes

_API_KEY_QUERY_RE = re.compile(r"(apiKey=)[^&\s\"]+", re.IGNORECASE)


class SensitiveQueryParamFilter(logging.Filter):
    """Mask ?apiKey=... query parameters in server access logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Sanitize record.msg and record.args in-place."""
        if isinstance(record.msg, str):
            record.msg = _API_KEY_QUERY_RE.sub(r"\1***", record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(
                _API_KEY_QUERY_RE.sub(r"\1***", arg) if isinstance(arg, str) else arg
                for arg in record.args
            )
        return True


def attach_uvicorn_access_filter() -> logging.Logger:
    """Attach SensitiveQueryParamFilter to uvicorn.access logger idempotently."""
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, SensitiveQueryParamFilter) for f in access_logger.filters):
        access_logger.addFilter(SensitiveQueryParamFilter())
    return access_logger


class ObservabilityRegistry:
    """Isolated OpenTelemetry TracerProvider and MeterProvider with explicit shutdown."""

    def __init__(self, service_name: str = "ai-security-incident-responder") -> None:
        resource = Resource.create({"service.name": service_name})
        self._tracer_provider = TracerProvider(resource=resource)
        self._meter_provider = MeterProvider(resource=resource)
        self._tracer = self._tracer_provider.get_tracer(service_name)
        self._meter = self._meter_provider.get_meter(service_name)
        self._lock = threading.Lock()
        self._shutdown_called = False

        self.operation_latency_ms = self._meter.create_histogram(
            name="incident_responder.operation.duration_ms",
            unit="ms",
            description="Operation latency in milliseconds.",
        )
        self.alerts_triaged_total = self._meter.create_counter(
            name="incident_responder.alerts.triaged",
            unit="1",
            description="Total security alerts triaged.",
        )
        self.quarantined_actions_total = self._meter.create_counter(
            name="incident_responder.actions.quarantined",
            unit="1",
            description="Total actions quarantined fail-closed.",
        )
        self.hitl_gated_plans_total = self._meter.create_counter(
            name="incident_responder.plans.hitl_gated",
            unit="1",
            description="Total plans requiring HITL approval.",
        )
        self.containment_receipts_total = self._meter.create_counter(
            name="incident_responder.containment.receipts",
            unit="1",
            description="Total containment execution receipts recorded.",
        )
        self.operation_errors_total = self._meter.create_counter(
            name="incident_responder.operation.errors",
            unit="1",
            description="Total operation errors recorded inside trace spans.",
        )

    @property
    def tracer_provider(self) -> TracerProvider:
        """Return underlying TracerProvider."""
        return self._tracer_provider

    @property
    def meter_provider(self) -> MeterProvider:
        """Return underlying MeterProvider."""
        return self._meter_provider

    @property
    def is_shutdown(self) -> bool:
        """Return whether shutdown() has been executed."""
        return self._shutdown_called

    @contextmanager
    def trace_span(
        self,
        name: str,
        attributes: Attributes = None,
    ) -> Iterator[Span]:
        """Execute a block inside an OpenTelemetry span and record duration/errors."""
        start = time.perf_counter()
        with self._tracer.start_as_current_span(name, attributes=attributes) as span:
            try:
                yield span
                span.set_status(Status(StatusCode.OK))
            except Exception as exc:
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, str(exc)))
                self.operation_errors_total.add(1, {"span.name": name})
                raise
            finally:
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                self.operation_latency_ms.record(elapsed_ms, {"span.name": name})

    def record_alert_triaged(self, attributes: Attributes = None) -> None:
        """Increment alerts_triaged_total counter."""
        self.alerts_triaged_total.add(1, attributes)

    def record_quarantined_action(self, attributes: Attributes = None) -> None:
        """Increment quarantined_actions_total counter."""
        self.quarantined_actions_total.add(1, attributes)

    def record_hitl_gated(self, attributes: Attributes = None) -> None:
        """Increment hitl_gated_plans_total counter."""
        self.hitl_gated_plans_total.add(1, attributes)

    def record_containment_receipt(self, attributes: Attributes = None) -> None:
        """Increment containment_receipts_total counter."""
        self.containment_receipts_total.add(1, attributes)

    def shutdown(self) -> None:
        """Explicitly shut down TracerProvider and MeterProvider to prevent leaks."""
        with self._lock:
            if self._shutdown_called:
                return
            self._tracer_provider.shutdown()
            self._meter_provider.shutdown()
            self._shutdown_called = True


_DEFAULT_REGISTRY: ObservabilityRegistry | None = None
_REGISTRY_LOCK = threading.Lock()


def get_observability() -> ObservabilityRegistry:
    """Return or lazily create the module-level ObservabilityRegistry."""
    global _DEFAULT_REGISTRY
    with _REGISTRY_LOCK:
        if _DEFAULT_REGISTRY is None or _DEFAULT_REGISTRY.is_shutdown:
            _DEFAULT_REGISTRY = ObservabilityRegistry()
        return _DEFAULT_REGISTRY


@contextmanager
def trace_span(name: str, attributes: Attributes = None) -> Iterator[Span]:
    """Convenience context manager delegating to the active ObservabilityRegistry."""
    with get_observability().trace_span(name, attributes=attributes) as span:
        yield span


def shutdown_observability() -> None:
    """Shut down the module-level ObservabilityRegistry if initialized."""
    global _DEFAULT_REGISTRY
    with _REGISTRY_LOCK:
        if _DEFAULT_REGISTRY is not None:
            _DEFAULT_REGISTRY.shutdown()
            _DEFAULT_REGISTRY = None
