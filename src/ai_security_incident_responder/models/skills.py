"""Portable agent skill manifest contract."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from ai_security_incident_responder.models.telemetry import ActionType


class SkillManifest(BaseModel):
    """Frozen Pydantic v2 frontmatter contract for `skills/<name>/SKILL.md`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    version: str = Field(min_length=1, max_length=32)
    description: str = Field(min_length=1, max_length=512)
    allowed_actions: tuple[ActionType, ...] = Field(min_length=1)
    requires_hitl: bool = True
    entrypoint_prompt: str = Field(min_length=1, max_length=128)
