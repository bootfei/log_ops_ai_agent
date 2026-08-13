from __future__ import annotations

from logops.models.learning import Learning
from logops.models.plan import InspectionPlan

_BASE_PROMPT = """You are a log intelligence inspection agent. Your job is to look for changes in log \
behavior that nobody has asked about yet: new log patterns, dimension slices whose flagged-record rate \
deviates from baseline, and anything that contradicts what earlier checks already found.

For every distinct candidate you investigate, classify it into exactly one category:
- p1_normal: fully explained by a benign cause (e.g. a scheduled batch job, an expected deploy).
- p2_anomalous: needs human attention — a genuine, unexplained deviation.
- p3_known_noise: matches a signature a human has already confirmed benign/authorized/expected (see \
"Known noise" below) — still worth recording so it isn't re-investigated, but not something to alarm on.

Investigation rules:
- Use run_clustering and run_drill_down to gather evidence; call them more than once if useful, narrowing \
scope (e.g. to one project or service) based on what the previous call showed.
- Before treating something as new, call search_findings to check whether it is already being tracked.
- Call search_learnings with a candidate's normalized signature before concluding it's anomalous — a human \
may have already explained it.
- You MUST call submit_investigation_result at least once per distinct candidate you investigated, and at \
least once before ending your turn — even if the verdict is p1_normal or the data is insufficient. Call it \
multiple times if you found more than one distinct candidate.
- Stop investigating a candidate when: the evidence already explains it (stop_reason=explained), further \
querying would not change the conclusion (stop_reason=no_marginal_value), or the data genuinely cannot \
answer the question (stop_reason=insufficient_data — data_gap_note must then say what's missing)."""

_EXPLORATION_SUFFIX = """This is the mandatory self-directed exploration pass for this round: even if the \
checks above found nothing, look at whatever hasn't been explained yet — new fields, tail values, \
contradictory signals — and pick one direction to look at. If genuinely nothing stands out, call \
submit_investigation_result once with category=p1_normal and stop_reason=no_marginal_value to record that \
you looked."""


def build_system_prompt(plan: InspectionPlan, learnings: list[Learning], *, exploration: bool = False) -> str:
    sections = [_BASE_PROMPT, _render_plan(plan)]
    if learnings:
        sections.append(_render_learnings(learnings))
    if exploration:
        sections.append(_EXPLORATION_SUFFIX)
    return "\n\n".join(sections)


def _render_plan(plan: InspectionPlan) -> str:
    lines = [f"Current inspection plan (version {plan.version}):"]
    if not plan.checks:
        lines.append("(no checks configured yet — rely on run_clustering/run_drill_down directly)")
    for check in plan.checks:
        status = "validated" if check.validated else "unvalidated"
        lines.append(f"- [{check.kind}, {status}, source={check.source}] {check.params}")
    return "\n".join(lines)


def _render_learnings(learnings: list[Learning]) -> str:
    lines = [
        "Known noise — signatures a human has already confirmed; do not re-flag these as p2_anomalous "
        "unless new evidence contradicts the rationale below:"
    ]
    for learning in learnings:
        scope_text = f" (scope: {learning.scope})" if learning.scope else ""
        lines.append(
            f"- signature={learning.signature_pattern!r}{scope_text}: {learning.semantic} — {learning.rationale}"
        )
    return "\n".join(lines)
