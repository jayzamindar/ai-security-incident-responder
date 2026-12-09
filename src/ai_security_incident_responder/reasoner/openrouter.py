"""Secondary OpenRouter fallback client and <think> block stripper."""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from ai_security_incident_responder.config import Settings
from ai_security_incident_responder.models.remediation import ProposedAction
from ai_security_incident_responder.models.telemetry import SecurityAlert
from ai_security_incident_responder.reasoner.client import check_ram_watchdog
from ai_security_incident_responder.reasoner.prompt_compiler import (
    compact_telemetry_alert,
    wrap_untrusted_telemetry,
)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.DOTALL | re.IGNORECASE)
DEFAULT_OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"


def strip_think_blocks(raw_text: str) -> str:
    """Strip <think>...</think> reasoning blocks and markdown code fences."""
    without_think = _THINK_BLOCK_RE.sub("", raw_text).strip()
    return _CODE_FENCE_RE.sub("", without_think).strip()


class OpenRouterFallbackClient:
    """Secondary OpenAI-compatible fallback client."""

    def __init__(
        self,
        settings: Settings,
        *,
        api_url: str = DEFAULT_OPENROUTER_URL,
    ) -> None:
        self._settings = settings
        self._api_url = api_url

    @property
    def model_name(self) -> str:
        """Return configured OpenRouter fallback model identifier."""
        return self._settings.openrouter_model_name

    def build_chat_payload(
        self,
        telemetry_json: str,
        system_instruction: str = "",
    ) -> dict[str, Any]:
        """Build OpenAI-compatible chat completion payload with capped output tokens."""
        wrapped = wrap_untrusted_telemetry(telemetry_json)
        messages: list[dict[str, str]] = []
        if system_instruction.strip():
            messages.append({"role": "system", "content": system_instruction.strip()})
        messages.append({"role": "user", "content": wrapped})
        return {
            "model": self.model_name,
            "messages": messages,
            "max_tokens": min(self._settings.max_output_tokens, 8192),
            "temperature": 0.0,
        }

    async def evaluate_alert(
        self,
        alert: SecurityAlert,
        *,
        system_instruction: str = "",
        client: httpx.AsyncClient | None = None,
    ) -> ProposedAction:
        """Evaluate SecurityAlert via OpenRouter, stripping <think> tags before validation."""
        check_ram_watchdog(self._settings.ram_watchdog_mb)
        if not self._settings.openrouter_api_key.strip():
            raise RuntimeError("OPENROUTER_API_KEY is not configured.")

        telemetry_json = compact_telemetry_alert(alert)
        payload = self.build_chat_payload(telemetry_json, system_instruction)
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._settings.openrouter_api_key}",
        }

        owns_client = client is None
        active_client = client if client is not None else httpx.AsyncClient(timeout=20.0)
        try:
            response = await active_client.post(self._api_url, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
        finally:
            if owns_client:
                await active_client.aclose()

        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            raise ValueError("OpenRouter response contained no choices.")
        content = choices[0].get("message", {}).get("content", "")
        cleaned = strip_think_blocks(str(content))
        if not cleaned:
            raise ValueError("OpenRouter returned empty content after stripping <think> blocks.")
        parsed = json.loads(cleaned)
        return ProposedAction.model_validate(parsed)
