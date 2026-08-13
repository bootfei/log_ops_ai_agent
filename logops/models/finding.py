from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

Category = Literal["p1_normal", "p2_anomalous", "p3_known_noise"]


class FindingState(str, Enum):
    NEW = "new"
    PERSISTING = "persisting"
    WORSENING = "worsening"
    RECURRING = "recurring"
    RESOLVING = "resolving"


class StopReason(str, Enum):
    EXPLAINED = "explained"
    NO_MARGINAL_VALUE = "no_marginal_value"
    INSUFFICIENT_DATA = "insufficient_data"


class InvestigationVerdict(BaseModel):
    """What the Agent must produce (via the submit_investigation_result tool)
    to end a round of investigation for one candidate. `origin_kind` +
    `normalized_signature` + `scope` together determine Finding identity —
    see logops.findings.identity.fingerprint."""

    origin_kind: Literal["pattern", "drill_down", "custom"]
    normalized_signature: str
    scope: dict[str, str] = Field(default_factory=dict)
    title: str
    category: Category
    summary: str
    severity_score: float = 0.0
    evidence_refs: list[str] = Field(default_factory=list)
    stop_reason: StopReason
    data_gap_note: str | None = None


class Finding(BaseModel):
    id: str
    fingerprint: str
    origin_kind: Literal["pattern", "drill_down", "custom"]
    normalized_signature: str
    title: str
    category: Category
    state: FindingState
    scope: dict[str, str] = Field(default_factory=dict)
    occurrence_count: int = 1
    first_seen_at: datetime
    last_seen_at: datetime
    rounds_absent: int = 0
    current_evidence: list[str] = Field(default_factory=list)
    evidence_history: list[str] = Field(default_factory=list)
    applied_learnings: list[str] = Field(default_factory=list)
    severity_score: float = 0.0
    updated_at: datetime
