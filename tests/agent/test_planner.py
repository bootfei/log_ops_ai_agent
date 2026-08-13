from datetime import datetime

import pytest

from logops.agent.planner import InspectionRunner, PlanStore
from logops.findings.store import FindingStore
from logops.learning.store import LearningStore
from logops.models.finding import FindingState
from logops.models.learning import Learning, LearningStatus
from logops.operators.clustering import PandasClusteringOperator
from logops.operators.drilldown import PandasDrillDownOperator
from logops.operators.sources.local_file import LocalFileLogSource

SAMPLE_LOG = "tests/fixtures/sample_logs/sample.log"
CURRENT = "2026-08-13T00:00:00/2026-08-13T01:00:00"
BASELINE = "2026-08-12T00:00:00/2026-08-12T01:00:00"


class FakeLLMClient:
    """Simulates the Agent by directly invoking the underlying tool
    functions, so InspectionRunner's orchestration (pre-executed checks,
    verdict application, absence tracking) can be tested without network
    access. `script` is a list of callables, one per expected run_tool_loop
    call, each receiving {tool_name: tool} for that round."""

    def __init__(self, script):
        self._script = list(script)
        self.calls = []

    def run_tool_loop(self, *, system, tools, user_message, max_iterations):
        self.calls.append({"system": system, "user_message": user_message, "max_iterations": max_iterations})
        tools_by_name = {t.name: t for t in tools}
        action = self._script.pop(0)
        action(tools_by_name)


def _window(spec: str, label: str):
    from logops.models.log import TimeWindow

    start, end = spec.split("/")
    return TimeWindow(start=datetime.fromisoformat(start), end=datetime.fromisoformat(end), label=label)


@pytest.fixture
def stores(tmp_path):
    finding_store = FindingStore(database_url=f"sqlite:///{tmp_path / 'findings.db'}")
    learning_store = LearningStore(database_url=f"sqlite:///{tmp_path / 'learnings.db'}")
    return finding_store, learning_store


def make_runner(llm, finding_store, learning_store, *, plan=None):
    from logops.models.plan import InspectionPlan

    plan = plan or InspectionPlan(plan_id="test", version=1, checks=[], updated_at=datetime.fromisoformat(CURRENT.split("/")[1]))
    return InspectionRunner(
        llm=llm,
        clustering_operator=PandasClusteringOperator(),
        drilldown_operator=PandasDrillDownOperator(),
        source=LocalFileLogSource(SAMPLE_LOG),
        finding_store=finding_store,
        learning_store=learning_store,
        plan=plan,
    )


def submit_pool_exhausted(tools_by_name):
    tools_by_name["submit_investigation_result"].func(
        origin_kind="pattern",
        normalized_signature="pool-exhausted-sig",
        title="Connection pool exhausted",
        category="p2_anomalous",
        summary="New pattern, 5 occurrences.",
        stop_reason="explained",
        scope={"service": "payment"},
        severity_score=5.0,
        evidence_refs=["clustering:0"],
        data_gap_note=None,
    )


def noop(tools_by_name):
    pass


def test_run_round_creates_new_finding_from_main_loop_verdict(stores):
    finding_store, learning_store = stores
    llm = FakeLLMClient([submit_pool_exhausted, noop])
    runner = make_runner(llm, finding_store, learning_store)

    result = runner.run_round(_window(CURRENT, "current"), {"yesterday_same_time": _window(BASELINE, "baseline")})

    assert len(result.verdicts) == 1
    assert len(result.findings_touched) == 1
    finding = result.findings_touched[0]
    assert finding.state == FindingState.NEW
    assert finding.category == "p2_anomalous"
    assert len(llm.calls) == 2
    assert llm.calls[1]["max_iterations"] < llm.calls[0]["max_iterations"]


def test_pre_executed_validated_checks_appear_in_first_user_message(stores, tmp_path):
    finding_store, learning_store = stores
    llm = FakeLLMClient([noop, noop])
    plan_store = PlanStore(database_url=f"sqlite:///{tmp_path / 'plan.db'}")
    plan = plan_store.load_or_create("test-source", now=datetime.fromisoformat(CURRENT.split("/")[1]))
    runner = make_runner(llm, finding_store, learning_store, plan=plan)

    runner.run_round(_window(CURRENT, "current"), {"yesterday_same_time": _window(BASELINE, "baseline")})

    assert "clustering" in llm.calls[0]["user_message"]
    assert "Connection pool exhausted" in llm.calls[0]["user_message"] or "template=" in llm.calls[0]["user_message"]


def test_finding_not_reconfirmed_next_round_is_marked_absent(stores):
    finding_store, learning_store = stores

    llm1 = FakeLLMClient([submit_pool_exhausted, noop])
    runner1 = make_runner(llm1, finding_store, learning_store)
    result1 = runner1.run_round(_window(CURRENT, "current"), {"yesterday_same_time": _window(BASELINE, "baseline")})
    fp = result1.findings_touched[0].fingerprint
    assert finding_store.get_by_fingerprint(fp).rounds_absent == 0

    llm2 = FakeLLMClient([noop, noop])
    runner2 = make_runner(llm2, finding_store, learning_store)
    result2 = runner2.run_round(_window(CURRENT, "current"), {"yesterday_same_time": _window(BASELINE, "baseline")})

    assert len(result2.absent_transitions) == 1
    assert result2.absent_transitions[0].fingerprint == fp
    assert finding_store.get_by_fingerprint(fp).rounds_absent == 1


def test_known_noise_verdict_confirms_matching_learning(stores):
    finding_store, learning_store = stores
    learning = Learning(
        id="l1",
        signature_pattern="pool-exhausted-sig",
        scope={},
        semantic="benign",
        rationale="already confirmed benign",
        source_finding_id=None,
        created_by="user",
        created_at=datetime.fromisoformat(CURRENT.split("/")[1]),
        status=LearningStatus.ACTIVE,
        confirmed_count=0,
    )
    learning_store.upsert(learning)

    def submit_known_noise(tools_by_name):
        tools_by_name["submit_investigation_result"].func(
            origin_kind="pattern",
            normalized_signature="pool-exhausted-sig",
            title="Connection pool exhausted",
            category="p3_known_noise",
            summary="Matches a known benign signature.",
            stop_reason="explained",
            scope={},
            severity_score=1.0,
            evidence_refs=[],
            data_gap_note=None,
        )

    llm = FakeLLMClient([submit_known_noise, noop])
    runner = make_runner(llm, finding_store, learning_store)
    runner.run_round(_window(CURRENT, "current"), {"yesterday_same_time": _window(BASELINE, "baseline")})

    assert learning_store.get_by_id("l1").confirmed_count == 1
