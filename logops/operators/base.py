from __future__ import annotations

from typing import Iterable, Protocol

from logops.models.log import LogRecord, TimeWindow
from logops.models.pattern import Pattern, PatternComparison
from logops.models.drilldown import DimensionSlice


class LogSource(Protocol):
    """Data-source-agnostic log reader. Concrete connectors (ELK/ClickHouse/Loki/
    cloud log services) implement this later; only LocalFileLogSource exists for
    the MVP. Operators never talk to a source's underlying storage directly."""

    def query(
        self, window: TimeWindow, filters: dict[str, str] | None = None
    ) -> Iterable[LogRecord]: ...


class ClusteringOperator(Protocol):
    """Groups similar log lines into Patterns and compares pattern presence
    across a current window and one or more historical baselines. Returns
    already-aggregated candidates — never raw log lines beyond a few samples —
    so the Agent's context stays bounded regardless of log volume."""

    def cluster(self, records: Iterable[LogRecord]) -> list[Pattern]: ...

    def compare(
        self,
        current_window: TimeWindow,
        baseline_windows: dict[str, TimeWindow],
        source: LogSource,
        group_by: tuple[str, ...] = (),
        top_k: int = 20,
    ) -> list[PatternComparison]: ...


class DrillDownOperator(Protocol):
    """Searches dimensions and dimension combinations (not just single fields)
    for the slice whose current-vs-baseline deviation is largest and best
    explains the overall delta."""

    def drill_down(
        self,
        current_window: TimeWindow,
        baseline_window: TimeWindow,
        source: LogSource,
        candidate_dimensions: tuple[str, ...],
        max_combination_depth: int = 2,
        top_k: int = 10,
    ) -> list[DimensionSlice]: ...
