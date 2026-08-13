from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import uuid4

from logops.agent.llm_client import LLMClient
from logops.agent.prompts import build_system_prompt
from logops.agent.tools import EvidenceLog, build_tools, format_dimension_slices, format_pattern_comparisons
from logops.config import settings
from logops.findings.state_machine import apply_verdict, mark_absent_findings
from logops.findings.store import FindingStore
from logops.learning.service import record_confirmation
from logops.learning.store import LearningStore
from logops.models.finding import Finding, InvestigationVerdict
from logops.models.learning import LearningStatus
from logops.models.log import TimeWindow
from logops.models.plan import CheckSpec, InspectionPlan
from logops.operators.base import ClusteringOperator, DrillDownOperator, LogSource
from logops.storage.db import PlanRow, SessionLocal, build_session_factory


def _default_plan(plan_id: str, now: datetime) -> InspectionPlan:
    """The initial, generic plan for a log source we know nothing about yet:
    clustering is safe to run unattended (it needs no prior knowledge of the
    schema), so it's pre-validated. Drill-down needs candidate dimension
    names we can't guess in advance, so it starts unvalidated — the Agent
    calls run_drill_down itself, informed by what clustering's `fields`
    output or a user probe tells it, until a human (or a future promotion
    workflow) validates a concrete set of dimensions."""

    return InspectionPlan(
        plan_id=plan_id,
        version=1,
        checks=[
            CheckSpec(
                check_id=str(uuid4()),
                kind="clustering",
                params={"group_by": [], "top_k": 20},
                validated=True,
                source="system_generated",
            ),
        ],
        updated_at=now,
    )


class PlanStore:
    """SQLAlchemy-backed CRUD over InspectionPlan, keyed by an arbitrary
    plan_id (the CLI defaults it to the log source path)."""

    def __init__(self, database_url: str | None = None):
        self._session_factory = build_session_factory(database_url) if database_url else SessionLocal

    def load_or_create(self, plan_id: str, *, now: datetime) -> InspectionPlan:
        with self._session_factory() as session:
            row = session.get(PlanRow, plan_id)
            if row is not None:
                return InspectionPlan(
                    plan_id=row.plan_id,
                    version=row.version,
                    checks=[CheckSpec(**c) for c in row.checks],
                    updated_at=row.updated_at,
                )
        plan = _default_plan(plan_id, now)
        self.save(plan)
        return plan

    def save(self, plan: InspectionPlan) -> None:
        with self._session_factory() as session:
            row = session.get(PlanRow, plan.plan_id)
            if row is None:
                row = PlanRow(plan_id=plan.plan_id)
                session.add(row)
            row.version = plan.version
            row.checks = [c.model_dump(mode="json") for c in plan.checks]
            row.updated_at = plan.updated_at
            session.commit()


@dataclass
class RoundResult:
    verdicts: list[InvestigationVerdict] = field(default_factory=list)
    findings_touched: list[Finding] = field(default_factory=list)
    absent_transitions: list[Finding] = field(default_factory=list)


class InspectionRunner:
    """Owns one round of inspection: runs the plan's validated checks
    deterministically, hands the Agent tools to investigate further, applies
    every verdict to the Finding state machine and matching Learnings, then
    ages out any tracked Finding not reconfirmed this round."""

    def __init__(
        self,
        llm: LLMClient,
        clustering_operator: ClusteringOperator,
        drilldown_operator: DrillDownOperator,
        source: LogSource,
        finding_store: FindingStore,
        learning_store: LearningStore,
        plan: InspectionPlan,
    ):
        self._llm = llm
        self._clustering_operator = clustering_operator
        self._drilldown_operator = drilldown_operator
        self._source = source
        self._finding_store = finding_store
        self._learning_store = learning_store
        self._plan = plan

    def run_round(
        self,
        current_window: TimeWindow,
        baseline_windows: dict[str, TimeWindow],
        *,
        now: datetime | None = None,
    ) -> RoundResult:
        now = now or current_window.end
        evidence_log = EvidenceLog()

        pre_executed_text = self._run_validated_checks(current_window, baseline_windows, evidence_log)
        tools = build_tools(
            clustering_operator=self._clustering_operator,
            drilldown_operator=self._drilldown_operator,
            source=self._source,
            current_window=current_window,
            baseline_windows=baseline_windows,
            finding_store=self._finding_store,
            learning_store=self._learning_store,
            evidence_log=evidence_log,
        )
        active_learnings = [
            learning for learning in self._learning_store.list_all() if learning.status != LearningStatus.REVOKED
        ]

        self._llm.run_tool_loop(
            system=build_system_prompt(self._plan, active_learnings, exploration=False),
            tools=tools,
            user_message=self._build_user_message(current_window, pre_executed_text, exploration=False),
            max_iterations=settings.max_iterations,
        )
        # Mandatory bounded self-directed exploration pass, even if the main
        # loop above already found something — shares evidence_log so the
        # round's final RoundResult reflects both passes together.
        self._llm.run_tool_loop(
            system=build_system_prompt(self._plan, active_learnings, exploration=True),
            tools=tools,
            user_message=self._build_user_message(current_window, pre_executed_text, exploration=True),
            max_iterations=settings.explore_max_iterations,
        )

        findings_touched = []
        for verdict in evidence_log.verdicts:
            finding = apply_verdict(verdict, self._finding_store, now=now)
            findings_touched.append(finding)
            self._maybe_record_learning_confirmation(verdict)

        confirmed_fingerprints = {finding.fingerprint for finding in findings_touched}
        absent_transitions = mark_absent_findings(self._finding_store, confirmed_fingerprints, now=now)

        return RoundResult(
            verdicts=evidence_log.verdicts,
            findings_touched=findings_touched,
            absent_transitions=absent_transitions,
        )

    def _maybe_record_learning_confirmation(self, verdict: InvestigationVerdict) -> None:
        if verdict.category != "p3_known_noise":
            return
        for learning in self._learning_store.find_applicable(verdict.normalized_signature, verdict.scope):
            record_confirmation(learning, self._learning_store)

    def _run_validated_checks(
        self, current_window: TimeWindow, baseline_windows: dict[str, TimeWindow], evidence_log: EvidenceLog
    ) -> str:
        blocks = []
        for check in self._plan.checks:
            if not check.validated:
                continue
            if check.kind == "clustering":
                comparisons = self._clustering_operator.compare(
                    current_window=current_window,
                    baseline_windows=baseline_windows,
                    source=self._source,
                    group_by=tuple(check.params.get("group_by", ())),
                    top_k=check.params.get("top_k", 20),
                )
                ref = evidence_log.record("clustering", comparisons)
                blocks.append(f"[{ref}] clustering ({check.check_id}):\n{format_pattern_comparisons(comparisons)}")
            elif check.kind == "drill_down" and baseline_windows:
                baseline_window = next(iter(baseline_windows.values()))
                slices = self._drilldown_operator.drill_down(
                    current_window=current_window,
                    baseline_window=baseline_window,
                    source=self._source,
                    candidate_dimensions=tuple(check.params.get("candidate_dimensions", ())),
                    max_combination_depth=check.params.get("max_combination_depth", 2),
                    top_k=check.params.get("top_k", 10),
                )
                ref = evidence_log.record("drill_down", slices)
                blocks.append(f"[{ref}] drill_down ({check.check_id}):\n{format_dimension_slices(slices)}")
            # custom_probe: no deterministic executor in the MVP; the Agent
            # still sees it listed in the system prompt's rendered plan.
        return "\n\n".join(blocks)

    def _build_user_message(
        self, current_window: TimeWindow, pre_executed_text: str, *, exploration: bool
    ) -> str:
        if exploration:
            return (
                f"Inspection round for window {current_window} — self-directed exploration pass.\n\n"
                "Look further using run_clustering/run_drill_down with parameters not yet tried, or "
                "search_findings/search_learnings, then submit a verdict."
            )
        return (
            f"Inspection round for window {current_window}.\n\n"
            f"Pre-executed stable checks:\n{pre_executed_text or '(none configured yet)'}\n\n"
            "Investigate further as needed, then submit a verdict for every distinct candidate."
        )
