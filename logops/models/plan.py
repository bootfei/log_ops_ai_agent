from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class CheckSpec(BaseModel):
    """One entry in an InspectionPlan. Only `validated=True` checks run every
    round without further confirmation — checks originating from a user probe
    are trusted immediately, but a Learning-promoted check earns `validated`
    only after crossing the promotion threshold (see logops.learning.service)."""

    check_id: str
    kind: Literal["clustering", "drill_down", "custom_probe"]
    params: dict[str, Any] = Field(default_factory=dict)
    validated: bool = False
    source: Literal["system_generated", "learning_promoted", "user_probe"] = "system_generated"


class InspectionPlan(BaseModel):
    plan_id: str
    version: int = 1
    checks: list[CheckSpec] = Field(default_factory=list)
    updated_at: datetime
