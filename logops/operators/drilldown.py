from __future__ import annotations

import itertools
from typing import Iterable

import pandas as pd

from logops.models.drilldown import DimensionSlice
from logops.models.log import LogRecord, TimeWindow
from logops.operators.base import LogSource

_DEFAULT_FLAGGED_LEVELS = ("WARN", "ERROR", "FATAL")
_MIN_SLICE_TOTAL = 3


def _records_to_frame(
    records: Iterable[LogRecord], dimensions: tuple[str, ...], flagged_levels: tuple[str, ...]
) -> pd.DataFrame:
    rows = []
    for record in records:
        row = {dim: record.fields.get(dim) for dim in dimensions}
        row["is_flagged"] = record.level in flagged_levels
        rows.append(row)
    return pd.DataFrame(rows, columns=[*dimensions, "is_flagged"])


class PandasDrillDownOperator:
    """Reference DrillDownOperator: treats WARN/ERROR/FATAL-level records as the
    'flagged' subset (configurable via `flagged_levels`) and searches every
    dimension and dimension-combination up to `max_combination_depth` for the
    slice whose flagged-count deviates most from what the baseline rate would
    predict for that slice's own traffic volume — not just the slice carrying
    the most traffic overall."""

    def __init__(
        self,
        flagged_levels: tuple[str, ...] = _DEFAULT_FLAGGED_LEVELS,
        min_slice_total: int = _MIN_SLICE_TOTAL,
    ):
        self._flagged_levels = flagged_levels
        self._min_slice_total = min_slice_total

    def drill_down(
        self,
        current_window: TimeWindow,
        baseline_window: TimeWindow,
        source: LogSource,
        candidate_dimensions: tuple[str, ...],
        max_combination_depth: int = 2,
        top_k: int = 10,
    ) -> list[DimensionSlice]:
        current_df = _records_to_frame(source.query(current_window), candidate_dimensions, self._flagged_levels)
        baseline_df = _records_to_frame(source.query(baseline_window), candidate_dimensions, self._flagged_levels)

        slices: list[DimensionSlice] = []
        for depth in range(1, max_combination_depth + 1):
            for combo in itertools.combinations(candidate_dimensions, depth):
                slices.extend(self._score_combo(current_df, baseline_df, combo))

        slices = [s for s in slices if (s.current_total + s.baseline_total) >= self._min_slice_total]
        slices.sort(key=lambda s: (-abs(s.contribution_score), -abs(s.significance_score)))
        return slices[:top_k]

    def _score_combo(
        self, current_df: pd.DataFrame, baseline_df: pd.DataFrame, combo: tuple[str, ...]
    ) -> list[DimensionSlice]:
        combo_cols = list(combo)
        current_valid = current_df.dropna(subset=combo_cols)
        baseline_valid = baseline_df.dropna(subset=combo_cols)
        if current_valid.empty and baseline_valid.empty:
            return []

        current_grouped = current_valid.groupby(combo_cols)["is_flagged"].agg(["sum", "count"])
        baseline_grouped = baseline_valid.groupby(combo_cols)["is_flagged"].agg(["sum", "count"])
        combined = current_grouped.join(
            baseline_grouped, how="outer", lsuffix="_current", rsuffix="_baseline"
        ).fillna(0)

        results = []
        for combo_values, row in combined.iterrows():
            if not isinstance(combo_values, tuple):
                combo_values = (combo_values,)
            current_count = int(row["sum_current"])
            current_total = int(row["count_current"])
            baseline_count = int(row["sum_baseline"])
            baseline_total = int(row["count_baseline"])
            if current_total == 0:
                continue

            baseline_rate = baseline_count / baseline_total if baseline_total else 0.0
            current_rate = current_count / current_total if current_total else 0.0
            expected_current_count = baseline_rate * current_total
            contribution_score = current_count - expected_current_count

            pooled_total = current_total + baseline_total
            pooled_rate = (current_count + baseline_count) / pooled_total if pooled_total else 0.0
            variance = pooled_rate * (1 - pooled_rate) * (1 / current_total + (1 / baseline_total if baseline_total else 0))
            se = variance**0.5
            significance_score = (current_rate - baseline_rate) / se if se > 0 else 0.0

            results.append(
                DimensionSlice(
                    dimensions=dict(zip(combo_cols, combo_values)),
                    current_count=current_count,
                    current_total=current_total,
                    baseline_count=baseline_count,
                    baseline_total=baseline_total,
                    contribution_score=round(contribution_score, 3),
                    significance_score=round(significance_score, 3),
                )
            )
        return results
