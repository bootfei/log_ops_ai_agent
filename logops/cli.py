from __future__ import annotations

from datetime import datetime

import typer

from logops.config import settings
from logops.findings.store import FindingStore
from logops.learning.service import apply_feedback
from logops.learning.store import LearningStore
from logops.models.finding import FindingState
from logops.models.log import TimeWindow
from logops.operators.clustering import PandasClusteringOperator
from logops.operators.drilldown import PandasDrillDownOperator
from logops.operators.sources.local_file import LocalFileLogSource

app = typer.Typer(help="Log intelligence inspection CLI")
findings_app = typer.Typer(help="Inspect and give feedback on tracked Findings")
app.add_typer(findings_app, name="findings")


def _parse_window(value: str, label: str = "current") -> TimeWindow:
    """Parses 'START/END' where START/END are ISO-8601 timestamps."""
    try:
        start_text, end_text = value.split("/", 1)
        return TimeWindow(start=datetime.fromisoformat(start_text), end=datetime.fromisoformat(end_text), label=label)
    except ValueError as exc:
        raise typer.BadParameter(f"expected 'START/END' ISO-8601 timestamps, got {value!r}") from exc


def _parse_baseline(value: str) -> tuple[str, TimeWindow]:
    """Parses 'LABEL=START/END'."""
    if "=" not in value:
        raise typer.BadParameter(f"expected 'LABEL=START/END', got {value!r}")
    label, window_text = value.split("=", 1)
    return label, _parse_window(window_text, label=label)


@app.command()
def cluster(
    source: str = typer.Option(..., "--source", help="Path to a local log file"),
    window: str = typer.Option(..., "--window", help="Current window as START/END ISO-8601"),
    baseline: list[str] = typer.Option(
        [], "--baseline", help="LABEL=START/END, repeatable (e.g. yesterday_same_time=2026-08-12T00:00:00/2026-08-12T01:00:00)"
    ),
    group_by: list[str] = typer.Option([], "--group-by", help="Field name to attach to each pattern, repeatable"),
    top_k: int = typer.Option(20, "--top-k"),
) -> None:
    """Cluster a log window into Patterns and compare counts against baselines."""
    current_window = _parse_window(window)
    baseline_windows = dict(_parse_baseline(b) for b in baseline)
    log_source = LocalFileLogSource(source)
    operator = PandasClusteringOperator()

    comparisons = operator.compare(
        current_window=current_window,
        baseline_windows=baseline_windows,
        source=log_source,
        group_by=tuple(group_by),
        top_k=top_k,
    )

    if not comparisons:
        typer.echo("No records found in the current window.")
        raise typer.Exit()

    for comparison in comparisons:
        flags = []
        if comparison.is_new:
            flags.append("NEW")
        if comparison.is_spiking:
            flags.append("SPIKING")
        if comparison.is_vanished:
            flags.append("VANISHED")
        flag_text = f" [{', '.join(flags)}]" if flags else ""
        baseline_text = ", ".join(f"{label}={count}" for label, count in comparison.baseline_counts.items())
        delta_text = f"{comparison.delta_ratio:+.0%}" if comparison.delta_ratio is not None else "n/a"
        typer.echo(f"{comparison.current_count:>4} current | baseline[{baseline_text}] | delta {delta_text}{flag_text}")
        typer.echo(f"      {comparison.pattern.template}")
        for sample in comparison.pattern.sample_raw:
            typer.echo(f"      sample: {sample}")
        typer.echo("")


@app.command()
def drilldown(
    source: str = typer.Option(..., "--source", help="Path to a local log file"),
    window: str = typer.Option(..., "--window", help="Current window as START/END ISO-8601"),
    baseline: str = typer.Option(..., "--baseline", help="Baseline window as START/END ISO-8601"),
    dimension: list[str] = typer.Option(..., "--dimension", help="Candidate dimension field name, repeatable"),
    max_depth: int = typer.Option(2, "--max-depth", help="Max dimension-combination depth to search"),
    top_k: int = typer.Option(10, "--top-k"),
) -> None:
    """Search dimensions and dimension combinations for the slice whose
    flagged-record rate deviates most from the baseline."""
    current_window = _parse_window(window, label="current")
    baseline_window = _parse_window(baseline, label="baseline")
    log_source = LocalFileLogSource(source)
    operator = PandasDrillDownOperator()

    slices = operator.drill_down(
        current_window=current_window,
        baseline_window=baseline_window,
        source=log_source,
        candidate_dimensions=tuple(dimension),
        max_combination_depth=max_depth,
        top_k=top_k,
    )

    if not slices:
        typer.echo("No slices met the minimum sample size in either window.")
        raise typer.Exit()

    for slice_ in slices:
        dims = ", ".join(f"{k}={v}" for k, v in slice_.dimensions.items())
        typer.echo(
            f"[{dims}] current={slice_.current_count}/{slice_.current_total} "
            f"({slice_.current_rate:.0%})  baseline={slice_.baseline_count}/{slice_.baseline_total} "
            f"({slice_.baseline_rate:.0%})  contribution={slice_.contribution_score:+.1f}  "
            f"significance={slice_.significance_score:+.2f}"
        )


@app.command()
def inspect(
    source: str = typer.Option(..., "--source", help="Path to a local log file"),
    window: str = typer.Option(..., "--window", help="Current window as START/END ISO-8601"),
    baseline: list[str] = typer.Option(
        [], "--baseline", help="LABEL=START/END, repeatable (e.g. yesterday_same_time=2026-08-12T00:00:00/2026-08-12T01:00:00)"
    ),
    plan_id: str = typer.Option(None, "--plan-id", help="Defaults to --source, so a plan is reused across rounds"),
    model: str = typer.Option(None, "--model", help=f"Defaults to {settings.model}"),
    effort: str = typer.Option(None, "--effort", help=f"Defaults to {settings.effort}"),
) -> None:
    """Run one round of Agent-driven inspection: pre-executed stable checks,
    LLM-directed deeper investigation, then Finding/Learning updates.
    Requires ANTHROPIC_API_KEY to be set."""
    from logops.agent.llm_client import AnthropicLLMClient
    from logops.agent.planner import InspectionRunner, PlanStore

    current_window = _parse_window(window, label="current")
    baseline_windows = dict(_parse_baseline(b) for b in baseline)
    log_source = LocalFileLogSource(source)

    plan_store = PlanStore()
    plan = plan_store.load_or_create(plan_id or source, now=current_window.end)

    finding_store = FindingStore()
    learning_store = LearningStore()
    llm = AnthropicLLMClient(model=model or settings.model, effort=effort or settings.effort)

    runner = InspectionRunner(
        llm=llm,
        clustering_operator=PandasClusteringOperator(),
        drilldown_operator=PandasDrillDownOperator(),
        source=log_source,
        finding_store=finding_store,
        learning_store=learning_store,
        plan=plan,
    )
    result = runner.run_round(current_window, baseline_windows)

    from logops.agent.reporting import render_round_result

    typer.echo(render_round_result(result))


@findings_app.command("list")
def findings_list(
    state: list[str] = typer.Option([], "--state", help="Filter by state, repeatable"),
) -> None:
    """List tracked Findings."""
    store = FindingStore()
    states = [FindingState(s) for s in state] if state else None
    results = store.list_by_state(states) if states else store.list_all()

    if not results:
        typer.echo("No findings tracked yet.")
        raise typer.Exit()

    for finding in results:
        typer.echo(
            f"{finding.id}  [{finding.state.value}]  {finding.category}  "
            f"occurrences={finding.occurrence_count}  scope={finding.scope}"
        )
        typer.echo(f"   {finding.title}")


@findings_app.command("feedback")
def findings_feedback(
    finding_id: str = typer.Argument(..., help="Finding id, from `logops findings list`"),
    semantic: str = typer.Option(..., "--semantic", help="benign | authorized | known_noise"),
    rationale: str = typer.Option(..., "--rationale", help="Why this is not a real problem"),
    scope: list[str] = typer.Option(
        [], "--scope", help="key=value, repeatable — narrows where this Learning applies (default: everywhere this signature recurs)"
    ),
) -> None:
    """Confirm a Finding is benign/authorized/known noise. Creates a Learning
    that suppresses this signature going forward and immediately
    recategorizes the Finding as p3_known_noise."""
    finding_store = FindingStore()
    learning_store = LearningStore()
    scope_override = dict(pair.split("=", 1) for pair in scope) if scope else None

    try:
        learning = apply_feedback(
            finding_id,
            semantic,
            rationale,
            finding_store,
            learning_store,
            scope_override=scope_override,
            now=datetime.now(),
        )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    typer.echo(f"Created Learning {learning.id} ({learning.status.value}) for signature {learning.signature_pattern!r}")


if __name__ == "__main__":
    app()
