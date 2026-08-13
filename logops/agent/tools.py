from __future__ import annotations

from typing import Literal

from anthropic.lib.tools import beta_tool

from logops.findings.store import FindingStore
from logops.learning.store import LearningStore
from logops.models.drilldown import DimensionSlice
from logops.models.finding import FindingState, InvestigationVerdict, StopReason
from logops.models.log import TimeWindow
from logops.models.pattern import PatternComparison
from logops.operators.base import ClusteringOperator, DrillDownOperator, LogSource


class EvidenceLog:
    """Accumulates every operator-call result made during one inspection round
    (so a verdict's evidence_refs point at something real) and every verdict
    the Agent submits. Shared by both the main investigation loop and the
    bounded self-directed exploration loop for the same round, so a single
    RoundResult can be built from everything collected across both."""

    def __init__(self) -> None:
        self.evidence: dict[str, object] = {}
        self.verdicts: list[InvestigationVerdict] = []

    def record(self, kind: str, payload: object) -> str:
        ref = f"{kind}:{len(self.evidence)}"
        self.evidence[ref] = payload
        return ref


def format_pattern_comparisons(comparisons: list[PatternComparison]) -> str:
    if not comparisons:
        return "(no patterns in this window)"
    lines = []
    for c in comparisons:
        flags = ",".join(
            flag for flag, on in (("NEW", c.is_new), ("SPIKING", c.is_spiking), ("VANISHED", c.is_vanished)) if on
        )
        baseline_text = ",".join(f"{label}={count}" for label, count in c.baseline_counts.items())
        lines.append(
            f"- pattern_id={c.pattern_id} current={c.current_count} baseline=[{baseline_text}] "
            f"flags=[{flags}] template={c.pattern.template!r}"
        )
    return "\n".join(lines)


def format_dimension_slices(slices: list[DimensionSlice]) -> str:
    if not slices:
        return "(no slices met the minimum sample size)"
    lines = []
    for s in slices:
        dims = ",".join(f"{k}={v}" for k, v in s.dimensions.items())
        lines.append(
            f"- [{dims}] current={s.current_count}/{s.current_total} ({s.current_rate:.0%}) "
            f"baseline={s.baseline_count}/{s.baseline_total} ({s.baseline_rate:.0%}) "
            f"contribution={s.contribution_score:+.1f} significance={s.significance_score:+.2f}"
        )
    return "\n".join(lines)


def build_tools(
    *,
    clustering_operator: ClusteringOperator,
    drilldown_operator: DrillDownOperator,
    source: LogSource,
    current_window: TimeWindow,
    baseline_windows: dict[str, TimeWindow],
    finding_store: FindingStore,
    learning_store: LearningStore,
    evidence_log: EvidenceLog,
) -> list:
    """Builds the tool set for one inspection round, closing over this
    round's operators/windows/stores so the Agent's tool calls don't need to
    thread that context through every call. Each function is decorated with
    @beta_tool, which infers the JSON tool schema from its type hints and
    docstring and lets Anthropic's tool_runner invoke it directly — no manual
    dispatch table needed."""

    @beta_tool
    def run_clustering(group_by: list[str] | None = None, top_k: int = 20) -> str:
        """Cluster the current window's logs into templates and compare
        counts against the configured historical baselines. Returns the
        ranked list of new/spiking/vanished patterns, each tagged with an
        evidence reference id to cite in submit_investigation_result.

        Args:
            group_by: Field names to attach to each pattern as context, e.g. ["service"].
            top_k: Maximum number of pattern comparisons to return.
        """
        comparisons = clustering_operator.compare(
            current_window=current_window,
            baseline_windows=baseline_windows,
            source=source,
            group_by=tuple(group_by or ()),
            top_k=top_k,
        )
        ref = evidence_log.record("clustering", comparisons)
        return f"[{ref}]\n{format_pattern_comparisons(comparisons)}"

    @beta_tool
    def run_drill_down(dimensions: list[str], max_combination_depth: int = 2, top_k: int = 10) -> str:
        """Search the given dimensions (and their combinations, up to
        max_combination_depth) for the slice whose flagged-record rate
        deviates most from the baseline window. Narrow `dimensions` to a
        smaller set (e.g. just within one project) based on what an earlier
        call already found, rather than re-searching everything each time.

        Args:
            dimensions: Candidate dimension field names to search, e.g. ["service", "region"].
            max_combination_depth: Maximum number of dimensions to combine when searching.
            top_k: Maximum number of slices to return.
        """
        baseline_window = next(iter(baseline_windows.values()))
        slices = drilldown_operator.drill_down(
            current_window=current_window,
            baseline_window=baseline_window,
            source=source,
            candidate_dimensions=tuple(dimensions),
            max_combination_depth=max_combination_depth,
            top_k=top_k,
        )
        ref = evidence_log.record("drill_down", slices)
        return f"[{ref}]\n{format_dimension_slices(slices)}"

    @beta_tool
    def search_findings(query: str | None = None, states: list[str] | None = None) -> str:
        """Search previously tracked Findings by keyword and/or state, to
        check whether a similar issue is already being tracked before
        creating a new one.

        Args:
            query: Substring to match against a Finding's title or scope values; omit to match all.
            states: Optional state names to filter by (new, persisting, worsening, recurring, resolving).
        """
        state_filter = [FindingState(s) for s in states] if states else None
        results = finding_store.search(query, state_filter)
        if not results:
            return "No matching findings."
        return "\n".join(
            f"- id={f.id} state={f.state.value} category={f.category} title={f.title!r} scope={f.scope}"
            for f in results
        )

    @beta_tool
    def search_learnings(signature: str, scope: dict[str, str] | None = None) -> str:
        """Check whether a human has already confirmed a business semantic
        (benign / authorized / known noise) for this signature, so a
        recurring false positive doesn't need to be re-explained.

        Args:
            signature: The normalized_signature to look up — a pattern_id, or a drill-down dimension signature.
            scope: Scope values to match against a Learning's own scope constraints, if any.
        """
        applicable = learning_store.find_applicable(signature, scope or {})
        if not applicable:
            return "No applicable learnings."
        return "\n".join(
            f"- id={l.id} semantic={l.semantic} status={l.status.value} rationale={l.rationale!r}"
            for l in applicable
        )

    @beta_tool
    def submit_investigation_result(
        origin_kind: Literal["pattern", "drill_down", "custom"],
        normalized_signature: str,
        title: str,
        category: Literal["p1_normal", "p2_anomalous", "p3_known_noise"],
        summary: str,
        stop_reason: Literal["explained", "no_marginal_value", "insufficient_data"],
        scope: dict[str, str] | None = None,
        severity_score: float = 0.0,
        evidence_refs: list[str] | None = None,
        data_gap_note: str | None = None,
    ) -> str:
        """Ends investigation of one candidate by submitting a structured
        verdict. Call this once per distinct candidate — call it multiple
        times in one round if you investigated more than one. You MUST call
        this at least once before ending your turn, even if the only verdict
        is p1_normal or the data was insufficient.

        Args:
            origin_kind: Where this candidate came from: a log pattern, a drill-down slice, or a custom probe.
            normalized_signature: The stable signature identifying this issue (a pattern_id for patterns, or the sorted dimension=value signature for drill-downs).
            title: A short human-readable title for this finding.
            category: p1_normal (explained, not a problem), p2_anomalous (needs attention), or p3_known_noise (matches a confirmed-benign signature).
            summary: A concise explanation of what was found and why, referencing evidence_refs.
            stop_reason: Why investigation stopped for this candidate.
            scope: Dimension values describing this finding's impact, e.g. {"service": "payment"}.
            severity_score: A rough numeric measure of how severe/contributory this occurrence is; used to detect worsening over time. Higher means more severe.
            evidence_refs: The evidence reference ids (from run_clustering/run_drill_down outputs) this verdict is based on.
            data_gap_note: Required when stop_reason is insufficient_data — what data is missing.
        """
        verdict = InvestigationVerdict(
            origin_kind=origin_kind,
            normalized_signature=normalized_signature,
            scope=scope or {},
            title=title,
            category=category,
            summary=summary,
            severity_score=severity_score,
            evidence_refs=list(evidence_refs or ()),
            stop_reason=StopReason(stop_reason),
            data_gap_note=data_gap_note,
        )
        evidence_log.verdicts.append(verdict)
        return f"Recorded verdict for {normalized_signature!r} as {category}."

    return [run_clustering, run_drill_down, search_findings, search_learnings, submit_investigation_result]
