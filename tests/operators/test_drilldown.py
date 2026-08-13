from datetime import datetime

from logops.models.log import TimeWindow
from logops.operators.drilldown import PandasDrillDownOperator
from logops.operators.sources.local_file import LocalFileLogSource

SAMPLE_LOG = "tests/fixtures/sample_logs/drilldown.log"


def _window(start: str, end: str, label: str) -> TimeWindow:
    return TimeWindow(start=datetime.fromisoformat(start), end=datetime.fromisoformat(end), label=label)


def test_drill_down_surfaces_the_injected_anomalous_combo():
    source = LocalFileLogSource(SAMPLE_LOG)
    current = _window("2026-08-13T00:00:00", "2026-08-13T05:00:00", "current")
    baseline = _window("2026-08-12T00:00:00", "2026-08-12T05:00:00", "baseline")

    slices = PandasDrillDownOperator().drill_down(
        current_window=current,
        baseline_window=baseline,
        source=source,
        candidate_dimensions=("service", "region", "version"),
        max_combination_depth=2,
        top_k=10,
    )

    assert slices, "expected at least one slice"
    top_dimension_sets = [frozenset(s.dimensions.items()) for s in slices[:3]]
    assert frozenset({("service", "payment"), ("region", "us-west")}) in top_dimension_sets

    top = slices[0]
    assert top.contribution_score > 0
    assert top.current_rate > top.baseline_rate


def test_slices_below_min_sample_size_are_dropped():
    source = LocalFileLogSource(SAMPLE_LOG)
    current = _window("2026-08-13T00:00:00", "2026-08-13T05:00:00", "current")
    baseline = _window("2026-08-12T00:00:00", "2026-08-12T05:00:00", "baseline")

    operator = PandasDrillDownOperator(min_slice_total=1000)
    slices = operator.drill_down(
        current_window=current,
        baseline_window=baseline,
        source=source,
        candidate_dimensions=("service", "region"),
        max_combination_depth=2,
        top_k=10,
    )
    assert slices == []


def test_single_dimension_depth_returns_top_level_slices_only():
    source = LocalFileLogSource(SAMPLE_LOG)
    current = _window("2026-08-13T00:00:00", "2026-08-13T05:00:00", "current")
    baseline = _window("2026-08-12T00:00:00", "2026-08-12T05:00:00", "baseline")

    slices = PandasDrillDownOperator().drill_down(
        current_window=current,
        baseline_window=baseline,
        source=source,
        candidate_dimensions=("service", "region", "version"),
        max_combination_depth=1,
        top_k=20,
    )
    assert all(len(s.dimensions) == 1 for s in slices)
