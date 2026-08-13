from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from typing import Iterable

import pandas as pd

from logops.models.log import LogRecord, TimeWindow
from logops.models.pattern import Pattern, PatternComparison
from logops.operators.base import LogSource

_KEY_VALUE_RE = re.compile(r"^(?P<key>[A-Za-z_][\w.\-]*)=(?P<value>.+)$")
_NUMERIC_RE = re.compile(r"^-?\d+(\.\d+)?(?P<suffix>[a-zA-Z%]*)$")
_ID_LIKE_RE = re.compile(r"^[A-Za-z0-9\-]{8,}$")

_SPIKE_RATIO = 2.0
_SPIKE_MIN_COUNT = 3


def _classify_token(token: str) -> str:
    """Returns the normalized form of a single whitespace-delimited token,
    replacing the variable part with <*> while keeping structural punctuation
    (brackets, key=, trailing commas, units) intact — this is what turns
    'wait=812ms' into 'wait=<*>ms' and '[worker-17]' into '[<*>]'."""

    trailing = ""
    core = token
    while core and core[-1] in ",;":
        trailing = core[-1] + trailing
        core = core[:-1]

    if core.startswith("[") and core.endswith("]") and len(core) > 2:
        return "[<*>]" + trailing
    if core.startswith("(") and core.endswith(")") and len(core) > 2:
        return "(<*>)" + trailing

    kv_match = _KEY_VALUE_RE.match(core)
    if kv_match:
        value = kv_match.group("value")
        numeric_match = _NUMERIC_RE.match(value)
        suffix = numeric_match.group("suffix") if numeric_match else ""
        return f"{kv_match.group('key')}=<*>{suffix}{trailing}"

    if _NUMERIC_RE.match(core) and any(ch.isdigit() for ch in core):
        numeric_match = _NUMERIC_RE.match(core)
        suffix = numeric_match.group("suffix") if numeric_match else ""
        return f"<*>{suffix}{trailing}"

    if _ID_LIKE_RE.match(core) and sum(ch.isdigit() for ch in core) >= 2:
        return "<*>" + trailing

    return token


def build_template(record: LogRecord) -> str:
    """Normalizes a LogRecord's message into a stable template: leading
    timestamp/level are dropped (they're already captured in the record's own
    fields), remaining tokens are individually classified as constant or
    variable. Two lines that differ only in variable values collapse to the
    same template."""

    message = record.raw
    if record.timestamp is not None:
        parts = message.split(None, 1)
        message = parts[1] if len(parts) > 1 else ""
    if record.level and message.startswith(record.level):
        message = message[len(record.level) :].lstrip()

    tokens = message.split()
    normalized = [_classify_token(tok) for tok in tokens]
    level_prefix = f"{record.level} " if record.level else ""
    return (level_prefix + " ".join(normalized)).strip()


def pattern_id_for(template: str) -> str:
    return hashlib.sha1(template.encode("utf-8")).hexdigest()[:16]


def _majority_fields(records: list[LogRecord], group_by: tuple[str, ...]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for key in group_by:
        values = Counter(r.fields.get(key) for r in records if key in r.fields)
        if values:
            fields[key] = values.most_common(1)[0][0]
    return fields


class PandasClusteringOperator:
    """Reference ClusteringOperator: normalizes each record into a template via
    `build_template`, groups with pandas, and compares group counts across
    windows. Only this class (and PandasDrillDownOperator) knows pandas
    exists — everything downstream sees Pattern/PatternComparison dataclasses."""

    def cluster(self, records: Iterable[LogRecord]) -> list[Pattern]:
        records = list(records)
        if not records:
            return []

        by_template: dict[str, list[LogRecord]] = defaultdict(list)
        for record in records:
            by_template[build_template(record)].append(record)

        patterns = []
        for template, group in by_template.items():
            patterns.append(
                Pattern(
                    pattern_id=pattern_id_for(template),
                    template=template,
                    sample_raw=tuple(r.raw for r in group[:3]),
                    fields={},
                )
            )
        return patterns

    def compare(
        self,
        current_window: TimeWindow,
        baseline_windows: dict[str, TimeWindow],
        source: LogSource,
        group_by: tuple[str, ...] = (),
        top_k: int = 20,
    ) -> list[PatternComparison]:
        current_records = list(source.query(current_window))
        current_by_template: dict[str, list[LogRecord]] = defaultdict(list)
        for record in current_records:
            current_by_template[build_template(record)].append(record)

        baseline_counts_by_template: dict[str, dict[str, int]] = defaultdict(dict)
        for label, window in baseline_windows.items():
            baseline_records = list(source.query(window))
            counts = pd.Series(
                [build_template(r) for r in baseline_records], dtype="object"
            ).value_counts()
            for template, count in counts.items():
                baseline_counts_by_template[template][label] = int(count)

        all_templates = set(current_by_template) | set(baseline_counts_by_template)
        baseline_labels = tuple(baseline_windows.keys())

        comparisons: list[PatternComparison] = []
        for template in all_templates:
            group = current_by_template.get(template, [])
            current_count = len(group)
            baseline_counts = {
                label: baseline_counts_by_template.get(template, {}).get(label, 0)
                for label in baseline_labels
            }
            baseline_values = list(baseline_counts.values())
            baseline_max = max(baseline_values) if baseline_values else 0
            baseline_avg = (sum(baseline_values) / len(baseline_values)) if baseline_values else 0.0

            is_new = current_count > 0 and baseline_max == 0
            is_vanished = current_count == 0 and baseline_max > 0
            is_spiking = (
                current_count >= _SPIKE_MIN_COUNT
                and baseline_max > 0
                and current_count >= baseline_max * _SPIKE_RATIO
            )
            delta_ratio = (
                (current_count / baseline_avg) - 1.0 if baseline_avg > 0 else None
            )

            sample_pool = group or []
            pattern = Pattern(
                pattern_id=pattern_id_for(template),
                template=template,
                sample_raw=tuple(r.raw for r in sample_pool[:3]),
                fields=_majority_fields(sample_pool, group_by),
            )
            comparisons.append(
                PatternComparison(
                    pattern_id=pattern.pattern_id,
                    pattern=pattern,
                    current_count=current_count,
                    baseline_counts=baseline_counts,
                    is_new=is_new,
                    is_vanished=is_vanished,
                    is_spiking=is_spiking,
                    delta_ratio=delta_ratio,
                )
            )

        def sort_key(item: PatternComparison) -> tuple[int, int, float]:
            interesting = item.is_new or item.is_spiking or item.is_vanished
            return (
                0 if interesting else 1,
                -item.current_count,
                -(item.delta_ratio or 0.0),
            )

        comparisons.sort(key=sort_key)
        return comparisons[:top_k]
