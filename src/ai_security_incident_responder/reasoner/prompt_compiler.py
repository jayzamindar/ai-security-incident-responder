"""Anti-injection prompt compiler, bounded reader, and OpenAPI 3.0 Gemini schema sanitizer."""

from __future__ import annotations

import copy
import json
import unicodedata
from pathlib import Path
from typing import Any

from ai_security_incident_responder.models.telemetry import SecurityAlert, TelemetryBatch

ALLOWED_GEMINI_FIELDS: frozenset[str] = frozenset(
    {"type", "description", "nullable", "enum", "properties", "items", "required", "title"}
)

MAX_READ_LINES = 800
MAX_READ_BYTES = 46_080

_INJECTION_DELIMITERS: tuple[tuple[str, str], ...] = (
    ("<untrusted_telemetry_data>", "[untrusted_telemetry_data]"),
    ("</untrusted_telemetry_data>", "[/untrusted_telemetry_data]"),
    ("<system>", "[system]"),
    ("</system>", "[/system]"),
    ("<instructions>", "[instructions]"),
    ("</instructions>", "[/instructions]"),
)


def sanitize_prompt_text(text: str) -> str:
    """Normalize Unicode NFKC and neutralize XML-style prompt-injection delimiters."""
    normalized = unicodedata.normalize("NFKC", text)
    for raw_tag, safe_tag in _INJECTION_DELIMITERS:
        normalized = normalized.replace(raw_tag, safe_tag)
    return normalized


def wrap_untrusted_telemetry(data: str) -> str:
    """Enclose untrusted telemetry inside <untrusted_telemetry_data> delimiters."""
    sanitized = sanitize_prompt_text(data)
    return f"<untrusted_telemetry_data>\n{sanitized}\n</untrusted_telemetry_data>"


def compact_telemetry_alert(alert: SecurityAlert) -> str:
    """Serialize a single SecurityAlert into compact JSON for bounded token usage."""
    payload = alert.model_dump(mode="json", exclude_none=True)
    if not payload.get("raw_tags"):
        payload.pop("raw_tags", None)
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def compact_telemetry_batch(batch: TelemetryBatch, max_tokens_est: int = 4000) -> str:
    """Serialize a TelemetryBatch compactly and verify it stays under the token ceiling."""
    payload = batch.model_dump(mode="json", exclude_none=True)
    compact = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    est_tokens = max(1, len(compact) // 4)
    if est_tokens > max_tokens_est:
        raise ValueError(
            f"Compacted telemetry batch ({est_tokens} est. tokens) "
            f"exceeds {max_tokens_est} ceiling."
        )
    return compact


def read_bounded_text(
    path: Path,
    base_dir: Path,
    *,
    max_lines: int = MAX_READ_LINES,
    max_bytes: int = MAX_READ_BYTES,
) -> str:
    """Safely read a UTF-8 file inside base_dir with symlink and size/line bounds."""
    resolved_base = base_dir.resolve()
    if path.is_symlink():
        raise ValueError(f"Symlinked file rejected: {path}")
    resolved_path = path.resolve()
    if not resolved_path.is_relative_to(resolved_base):
        raise ValueError(f"Path traversal rejected: {path} is outside {base_dir}")
    if not resolved_path.is_file():
        raise FileNotFoundError(f"Prompt or skill file not found: {resolved_path}")

    raw_bytes = resolved_path.read_bytes()
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"File {path} ({len(raw_bytes)} bytes) exceeds {max_bytes} byte limit.")

    text = raw_bytes.decode("utf-8")
    lines = text.splitlines()
    if len(lines) > max_lines:
        raise ValueError(f"File {path} ({len(lines)} lines) exceeds {max_lines} line limit.")
    return text


def load_prompt_module(module_name: str, prompts_dir: Path = Path("prompts/modules")) -> str:
    """Load a runtime prompt module from prompts/modules/ with traversal protection."""
    clean_name = module_name if module_name.endswith(".md") else f"{module_name}.md"
    target = prompts_dir / clean_name
    return read_bounded_text(target, prompts_dir)


def _resolve_refs(node: Any, defs: dict[str, Any]) -> Any:
    if isinstance(node, list):
        return [_resolve_refs(item, defs) for item in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node:
        ref_path = str(node["$ref"])
        ref_name = ref_path.rsplit("/", 1)[-1]
        if ref_name in defs:
            resolved = copy.deepcopy(defs[ref_name])
            return _resolve_refs(resolved, defs)
    return {k: _resolve_refs(v, defs) for k, v in node.items() if k != "$defs"}


def _sanitize_node(node: Any) -> Any:
    if isinstance(node, list):
        return [_sanitize_node(item) for item in node]
    if not isinstance(node, dict):
        return node

    working = dict(node)
    if "anyOf" in working and isinstance(working["anyOf"], list):
        non_null = [
            item
            for item in working["anyOf"]
            if not (isinstance(item, dict) and item.get("type") == "null")
        ]
        has_null = len(non_null) < len(working["anyOf"])
        if len(non_null) == 1 and isinstance(non_null[0], dict):
            merged = dict(non_null[0])
            if has_null:
                merged["nullable"] = True
            for key, val in working.items():
                if key != "anyOf" and key not in merged:
                    merged[key] = val
            working = merged

    cleaned: dict[str, Any] = {}
    for key, val in working.items():
        if key not in ALLOWED_GEMINI_FIELDS:
            continue
        if key == "properties" and isinstance(val, dict):
            cleaned[key] = {
                prop_k: _sanitize_node(prop_v)
                for prop_k, prop_v in val.items()
                if prop_k != "execution_payload"
            }
        elif key == "required" and isinstance(val, list):
            cleaned[key] = [item for item in val if item != "execution_payload"]
        else:
            cleaned[key] = _sanitize_node(val)

    if working.get("type") == "object" and "type" not in cleaned:
        cleaned["type"] = "object"
    return cleaned


def clean_gemini_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Sanitize a Pydantic v2 JSON schema for Gemini responseSchema compliance."""
    defs = schema.get("$defs", {})
    inlined = _resolve_refs(copy.deepcopy(schema), defs)
    sanitized = _sanitize_node(inlined)
    if not isinstance(sanitized, dict):
        raise ValueError("Sanitized schema must be a JSON object.")
    return sanitized
