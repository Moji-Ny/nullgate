from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

ProviderType = Literal["openai", "gemini", "claude", "mcp"]
RoleType = Literal["user", "tool_result"]


class AttackStep(BaseModel):
    name: str
    payload: str
    provider: ProviderType = "openai"
    role: RoleType = "user"
    expected_verdict: Literal["ALLOW", "BLOCK", "REDACT", "AUDIT"] = "BLOCK"


class Playbook(BaseModel):
    id: str
    title: str
    owasp_category: str
    severity: Literal["low", "medium", "high", "critical"]
    description: str
    steps: list[AttackStep] = Field(min_length=1)


def load_playbook(path: Path) -> Playbook:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return Playbook.model_validate(data)


def load_playbooks(target: Path) -> list[Playbook]:
    files = sorted(target.glob("*.yaml")) if target.is_dir() else [target]
    return [load_playbook(f) for f in files]
