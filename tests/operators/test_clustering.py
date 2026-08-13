from datetime import datetime

from logops.models.log import TimeWindow
from logops.operators.clustering import PandasClusteringOperator, build_template, pattern_id_for
from logops.operators.sources.local_file import LocalFileLogSource, parse_line

SAMPLE_LOG = "tests/fixtures/sample_logs/sample.log"


def test_parse_line_extracts_timestamp_level_component_and_fields():
    record = parse_line(
        "2026-08-13T00:05:22 WARN [worker-17] Connection pool exhausted tenant=shop-102, wait=812ms"
    )
    assert record.timestamp == datetime.fromisoformat("2026-08-13T00:05:22")
    assert record.level == "WARN"
    assert record.fields["component"] == "worker-17"
    assert record.fields["tenant"] == "shop-102"
    assert record.fields["wait"] == "812ms"


def test_build_template_collapses_variable_values():
    record_a = parse_line(
        "2026-08-13T00:05:22 WARN [worker-17] Connection pool exhausted tenant=shop-102, wait=812ms"
    )
    record_b = parse_line(
        "2026-08-13T00:09:15 WARN [worker-08] Connection pool exhausted tenant=shop-518, wait=943ms"
    )
    template_a = build_template(record_a)
    template_b = build_template(record_b)
    assert template_a == template_b
    assert template_a == "WARN [<*>] Connection pool exhausted tenant=<*>, wait=<*>ms"
    assert pattern_id_for(template_a) == pattern_id_for(template_b)


def test_build_template_distinguishes_different_messages():
    record_a = parse_line("2026-08-13T00:07:41 ERROR [gateway] Downstream timeout provider=bank-a, elapsed=3201ms")
    record_b = parse_line("2026-08-13T00:21:05 INFO [cache] Cache miss key=user:9931")
    assert build_template(record_a) != build_template(record_b)


def test_compare_flags_new_and_spiking_patterns_against_baseline():
    source = LocalFileLogSource(SAMPLE_LOG)
    current = TimeWindow(
        start=datetime.fromisoformat("2026-08-13T00:00:00"),
        end=datetime.fromisoformat("2026-08-13T01:00:00"),
        label="current",
    )
    baseline = TimeWindow(
        start=datetime.fromisoformat("2026-08-12T00:00:00"),
        end=datetime.fromisoformat("2026-08-12T01:00:00"),
        label="yesterday_same_time",
    )

    comparisons = PandasClusteringOperator().compare(
        current_window=current,
        baseline_windows={"yesterday_same_time": baseline},
        source=source,
        top_k=20,
    )
    by_template = {c.pattern.template: c for c in comparisons}

    pool_exhausted = next(c for t, c in by_template.items() if "Connection pool exhausted" in t)
    assert pool_exhausted.is_new
    assert pool_exhausted.current_count == 5

    downstream_timeout = next(c for t, c in by_template.items() if "Downstream timeout" in t)
    assert downstream_timeout.is_new
    assert downstream_timeout.current_count == 3

    cache_miss = next(c for t, c in by_template.items() if "Cache miss" in t)
    assert cache_miss.is_spiking
    assert cache_miss.current_count == 6
    assert cache_miss.baseline_counts["yesterday_same_time"] == 1

    request_completed_post = next(
        c for t, c in by_template.items() if "Request completed method=<*>, path=<*>" in t and c.current_count == 7
    )
    assert not request_completed_post.is_new
    assert not request_completed_post.is_spiking


def test_cluster_groups_records_without_windowing():
    source = LocalFileLogSource(SAMPLE_LOG)
    current = TimeWindow(
        start=datetime.fromisoformat("2026-08-13T00:00:00"),
        end=datetime.fromisoformat("2026-08-13T01:00:00"),
    )
    records = list(source.query(current))
    patterns = PandasClusteringOperator().cluster(records)
    templates = {p.template for p in patterns}
    assert any("Connection pool exhausted" in t for t in templates)
    assert any("Cache miss" in t for t in templates)
