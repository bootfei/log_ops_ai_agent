from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Pattern:
    """A log template produced by normalizing variable parts of similar raw lines.
    `pattern_id` is a stable hash of `template` — the same template always
    produces the same id, which is what lets us compare pattern presence across
    independently-clustered time windows without a shared clustering session."""

    pattern_id: str
    template: str
    sample_raw: tuple[str, ...]
    fields: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class PatternComparison:
    """A Pattern's occurrence count in the current window vs one or more
    labelled historical baselines — this, not the raw Pattern list, is what the
    Agent actually consumes as a candidate."""

    pattern_id: str
    pattern: Pattern
    current_count: int
    baseline_counts: dict[str, int]
    is_new: bool
    is_vanished: bool
    is_spiking: bool
    delta_ratio: float | None
