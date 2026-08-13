from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class LearningStatus(str, Enum):
    ACTIVE = "active"      # in effect immediately: injected into the Agent's system prompt
    PROMOTED = "promoted"  # confirmed enough times to be treated as a stable rule
    REVOKED = "revoked"    # human retracted it


class Learning(BaseModel):
    """A human-confirmed business semantic (e.g. "USER_CANCEL is a normal
    cancellation", "ci-bot rotating keys at night is authorized") that
    resolves an Unknown Known false positive and should be reused instead of
    re-explained every round."""

    id: str
    signature_pattern: str
    scope: dict[str, str] = Field(default_factory=dict)
    semantic: Literal["benign", "authorized", "known_noise"]
    rationale: str
    source_finding_id: str | None = None
    created_by: str
    created_at: datetime
    status: LearningStatus
    confirmed_count: int = 0
