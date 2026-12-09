"""AI reasoning engines: Gemini primary, OpenRouter fallback, cascade, and skills."""

from ai_security_incident_responder.reasoner.cascade import CascadeResult, ReasonerCascade
from ai_security_incident_responder.reasoner.client import (
    CircuitBreakerTrippedError,
    GeminiReasonerClient,
    RamWatchdogError,
    TokenBudgetTracker,
    check_ram_watchdog,
    compute_full_jitter_delay,
)
from ai_security_incident_responder.reasoner.openrouter import (
    OpenRouterFallbackClient,
    strip_think_blocks,
)
from ai_security_incident_responder.reasoner.prompt_compiler import (
    ALLOWED_GEMINI_FIELDS,
    clean_gemini_schema,
    compact_telemetry_alert,
    compact_telemetry_batch,
    load_prompt_module,
    read_bounded_text,
    sanitize_prompt_text,
    wrap_untrusted_telemetry,
)
from ai_security_incident_responder.reasoner.skills_loader import LoadedSkill, load_skill

__all__ = [
    "ALLOWED_GEMINI_FIELDS",
    "CascadeResult",
    "CircuitBreakerTrippedError",
    "GeminiReasonerClient",
    "LoadedSkill",
    "OpenRouterFallbackClient",
    "RamWatchdogError",
    "ReasonerCascade",
    "TokenBudgetTracker",
    "check_ram_watchdog",
    "clean_gemini_schema",
    "compact_telemetry_alert",
    "compact_telemetry_batch",
    "compute_full_jitter_delay",
    "load_prompt_module",
    "load_skill",
    "read_bounded_text",
    "sanitize_prompt_text",
    "strip_think_blocks",
    "wrap_untrusted_telemetry",
]
