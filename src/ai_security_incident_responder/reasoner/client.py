"""Primary Gemini 3.8 Flash High reasoner client with token/cost/RAM circuit breakers."""

from __future__ import annotations

import asyncio
import json
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import psutil  # type: ignore[import-untyped]

from ai_security_incident_responder.config import Settings
from ai_security_incident_responder.models.remediation import ProposedAction
from ai_security_incident_responder.models.telemetry import SecurityAlert
from ai_security_incident_responder.reasoner.prompt_compiler import (
    clean_gemini_schema,
    compact_telemetry_alert,
    wrap_untrusted_telemetry,
)

DEFAULT_GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
TRANSIENT_HTTP_STATUS_CODES: frozenset[int] = frozenset({429, 503})
MAX_RETRY_ATTEMPTS = 3
BACKOFF_BASE_SECONDS = 1.0
BACKOFF_MAX_SECONDS = 8.0


class CircuitBreakerTrippedError(RuntimeError):
    """Raised when session token budget or daily USD cost ceiling is breached."""


class RamWatchdogError(MemoryError):
    """Raised when process RSS approaches the 2048MB RAM ceiling."""


def check_ram_watchdog(limit_mb: int = 1750, estimated_buffer_mb: float = 0.0) -> float:
    """Return current RSS in MB or raise RamWatchdogError if ceiling is breached."""
    rss_mb = float(psutil.Process().memory_info().rss) / (1024 * 1024)
    if (rss_mb + estimated_buffer_mb) >= float(limit_mb):
        raise RamWatchdogError(
            f"RAM watchdog triggered: rss={rss_mb:.1f}MB + buffer={estimated_buffer_mb:.1f}MB "
            f">= {limit_mb}MB ceiling."
        )
    return rss_mb


def compute_full_jitter_delay(
    attempt: int,
    base_seconds: float = BACKOFF_BASE_SECONDS,
    max_seconds: float = BACKOFF_MAX_SECONDS,
    rng: Callable[[float, float], float] = random.uniform,
) -> float:
    """Compute exponential backoff delay with full jitter for retry attempt (0-indexed)."""
    cap = min(max_seconds, base_seconds * (2**attempt))
    return rng(0.0, cap)


@dataclass
class TokenBudgetTracker:
    """Tracks cumulative session tokens and USD spend for circuit breaking."""

    max_session_tokens: int
    daily_cost_limit_usd: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    tripped: bool = field(default=False, init=False)

    def record_usage(
        self,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float = 0.0,
    ) -> None:
        """Accumulate usage and trip circuit breaker if ceilings are breached."""
        self.prompt_tokens += max(0, prompt_tokens)
        self.completion_tokens += max(0, completion_tokens)
        self.estimated_cost_usd += max(0.0, cost_usd)
        total_tokens = self.prompt_tokens + self.completion_tokens
        if (
            total_tokens > self.max_session_tokens
            or self.estimated_cost_usd > self.daily_cost_limit_usd
        ):
            self.tripped = True


class GeminiReasonerClient:
    """Primary Gemini reasoner configuration, backoff, and structured output client."""

    def __init__(
        self,
        settings: Settings,
        *,
        api_base: str = DEFAULT_GEMINI_API_BASE,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self._settings = settings
        self._api_base = api_base.rstrip("/")
        self._sleep_fn = sleep_fn
        self._rng_fn = rng_fn
        self.budget = TokenBudgetTracker(
            max_session_tokens=settings.max_session_token_budget,
            daily_cost_limit_usd=settings.daily_api_cost_limit_usd,
        )

    @property
    def model_name(self) -> str:
        """Return dynamically configured Gemini model name."""
        return self._settings.gemini_model_name

    def build_generation_payload(
        self,
        telemetry_json: str,
        system_instruction: str = "",
    ) -> dict[str, Any]:
        """Build Gemini request payload with thinkingBudget, maxOutputTokens, and schema."""
        schema = clean_gemini_schema(ProposedAction.model_json_schema())
        wrapped = wrap_untrusted_telemetry(telemetry_json)
        payload: dict[str, Any] = {
            "model": self.model_name,
            "contents": [{"role": "user", "parts": [{"text": wrapped}]}],
            "generationConfig": {
                "maxOutputTokens": min(self._settings.max_output_tokens, 8192),
                "thinkingConfig": {"thinkingBudget": self._settings.gemini_thinking_budget},
                "responseMimeType": "application/json",
                "responseSchema": schema,
            },
        }
        if system_instruction.strip():
            payload["systemInstruction"] = {"parts": [{"text": system_instruction.strip()}]}
        return payload

    async def evaluate_alert(
        self,
        alert: SecurityAlert,
        *,
        system_instruction: str = "",
        client: httpx.AsyncClient | None = None,
    ) -> ProposedAction:
        """Evaluate a SecurityAlert via Gemini with backoff, RAM watch, and budget breaker."""
        if self.budget.tripped:
            raise CircuitBreakerTrippedError("Session token or daily cost circuit breaker tripped.")
        check_ram_watchdog(self._settings.ram_watchdog_mb)
        if not self._settings.gemini_api_key.strip():
            raise RuntimeError("GEMINI_API_KEY is not configured.")

        telemetry_json = compact_telemetry_alert(alert)
        payload = self.build_generation_payload(telemetry_json, system_instruction)
        url = f"{self._api_base}/{self.model_name}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self._settings.gemini_api_key,
        }

        owns_client = client is None
        active_client = client if client is not None else httpx.AsyncClient(timeout=20.0)
        try:
            response_data = await self._post_with_retry(active_client, url, headers, payload)
        finally:
            if owns_client:
                await active_client.aclose()

        usage = response_data.get("usageMetadata", {})
        prompt_tokens = int(usage.get("promptTokenCount", 0))
        completion_tokens = int(usage.get("candidatesTokenCount", 0))
        # Conservative planning estimate ($0.15/1M in, $0.60/1M out) when provider omits cost.
        est_cost = (prompt_tokens * 0.15 + completion_tokens * 0.60) / 1_000_000.0
        self.budget.record_usage(prompt_tokens, completion_tokens, est_cost)

        candidates = response_data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise ValueError("Gemini response contained no candidates.")
        parts = candidates[0].get("content", {}).get("parts", [])
        if not parts or not isinstance(parts[0], dict) or "text" not in parts[0]:
            raise ValueError("Gemini response candidate missing text part.")

        raw_text = str(parts[0]["text"]).strip()
        if not raw_text:
            raise ValueError("Gemini returned empty response text.")
        parsed = json.loads(raw_text)
        return ProposedAction.model_validate(parsed)

    async def _post_with_retry(
        self,
        client: httpx.AsyncClient,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """POST to Gemini API with 3-attempt exponential backoff + full jitter on 429/503."""
        last_error: Exception | None = None
        for attempt in range(MAX_RETRY_ATTEMPTS):
            response = await client.post(url, headers=headers, json=payload)
            if response.status_code in TRANSIENT_HTTP_STATUS_CODES:
                last_error = httpx.HTTPStatusError(
                    f"Transient HTTP {response.status_code} from Gemini API.",
                    request=response.request,
                    response=response,
                )
                if attempt < MAX_RETRY_ATTEMPTS - 1:
                    delay = compute_full_jitter_delay(attempt, rng=self._rng_fn)
                    await self._sleep_fn(delay)
                continue
            response.raise_for_status()
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError("Gemini API returned non-object JSON payload.")
            return data

        assert last_error is not None
        raise last_error
