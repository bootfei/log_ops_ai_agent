from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DimensionSlice:
    """One candidate dimension-combination (e.g. {"service": "gateway", "region": "us-west"})
    ranked by how much of the current-vs-baseline delta it explains — the drill-down
    operator's output, before the Agent decides whether it's worth narrowing into further."""

    dimensions: dict[str, str]
    current_count: int
    current_total: int
    baseline_count: int
    baseline_total: int
    contribution_score: float
    significance_score: float

    @property
    def current_rate(self) -> float:
        return self.current_count / self.current_total if self.current_total else 0.0

    @property
    def baseline_rate(self) -> float:
        return self.baseline_count / self.baseline_total if self.baseline_total else 0.0
