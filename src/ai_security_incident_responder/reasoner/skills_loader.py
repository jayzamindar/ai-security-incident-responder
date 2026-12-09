"""Portable Agent Skills loader with path-traversal and symlink isolation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ai_security_incident_responder.models.skills import SkillManifest
from ai_security_incident_responder.reasoner.prompt_compiler import read_bounded_text

_FORBIDDEN_CODE_EXEC_RE = re.compile(r"\b(?:exec|eval|__import__)\s*\(")
_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


@dataclass(frozen=True)
class LoadedSkill:
    """Validated skill manifest paired with its sanitized markdown instructions."""

    manifest: SkillManifest
    instructions: str
    path: Path


def _parse_frontmatter_value(raw_val: str) -> Any:
    val = raw_val.strip()
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [item.strip().strip("\"'") for item in inner.split(",") if item.strip()]
    return val.strip("\"'")


def _parse_yaml_frontmatter(frontmatter: str) -> dict[str, Any]:
    """Parse simple YAML key-value and list frontmatter without eval or PyYAML."""
    data: dict[str, Any] = {}
    current_list_key: str | None = None
    for raw_line in frontmatter.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("- ") and current_list_key is not None:
            existing = data.setdefault(current_list_key, [])
            if isinstance(existing, list):
                existing.append(line[2:].strip().strip("\"'"))
            continue
        current_list_key = None
        if ":" not in line:
            raise ValueError(f"Invalid frontmatter line: {raw_line!r}")
        key, raw_val = line.split(":", 1)
        clean_key = key.strip()
        if not raw_val.strip():
            data[clean_key] = []
            current_list_key = clean_key
        else:
            data[clean_key] = _parse_frontmatter_value(raw_val)
    return data


def load_skill(skill_name: str, skills_dir: Path = Path("skills")) -> LoadedSkill:
    """Load and validate `skills/<skill_name>/SKILL.md` with strict containment."""
    if not _SKILL_NAME_RE.match(skill_name):
        raise ValueError(f"Invalid skill name rejected: {skill_name!r}")

    resolved_base = skills_dir.resolve()
    skill_subdir = skills_dir / skill_name
    if skill_subdir.is_symlink():
        raise ValueError(f"Symlinked skill directory rejected: {skill_subdir}")

    skill_file = skill_subdir / "SKILL.md"
    content = read_bounded_text(skill_file, resolved_base)

    if _FORBIDDEN_CODE_EXEC_RE.search(content):
        raise ValueError(f"Dynamic code execution pattern forbidden in skill: {skill_name}")

    lines = content.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        raise ValueError(f"Skill {skill_name} missing YAML frontmatter delimiter '---'.")

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError(f"Skill {skill_name} missing closing frontmatter delimiter '---'.")

    raw_fm = "\n".join(lines[1:end_idx])
    instructions = "\n".join(lines[end_idx + 1 :]).strip()
    parsed_fm = _parse_yaml_frontmatter(raw_fm)
    manifest = SkillManifest.model_validate(parsed_fm)
    return LoadedSkill(manifest=manifest, instructions=instructions, path=skill_file.resolve())
