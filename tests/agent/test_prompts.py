from datetime import datetime

from logops.agent.prompts import build_system_prompt
from logops.models.learning import Learning, LearningStatus
from logops.models.plan import CheckSpec, InspectionPlan

NOW = datetime.fromisoformat("2026-08-13T00:00:00")


def make_plan(**overrides) -> InspectionPlan:
    defaults = dict(
        plan_id="test-plan",
        version=1,
        checks=[
            CheckSpec(
                check_id="c1", kind="clustering", params={"top_k": 20}, validated=True, source="system_generated"
            )
        ],
        updated_at=NOW,
    )
    defaults.update(overrides)
    return InspectionPlan(**defaults)


def make_learning(**overrides) -> Learning:
    defaults = dict(
        id="l1",
        signature_pattern="pattern-abc",
        scope={},
        semantic="benign",
        rationale="USER_CANCEL is a normal business cancellation.",
        source_finding_id=None,
        created_by="user",
        created_at=NOW,
        status=LearningStatus.ACTIVE,
        confirmed_count=0,
    )
    defaults.update(overrides)
    return Learning(**defaults)


def test_prompt_includes_plan_checks():
    prompt = build_system_prompt(make_plan(), [])
    assert "clustering" in prompt
    assert "validated" in prompt
    assert "system_generated" in prompt


def test_prompt_includes_active_learnings():
    prompt = build_system_prompt(make_plan(), [make_learning()])
    assert "pattern-abc" in prompt
    assert "USER_CANCEL" in prompt


def test_prompt_omits_learning_section_when_none_active():
    prompt = build_system_prompt(make_plan(), [])
    assert "do not re-flag these as p2_anomalous" not in prompt


def test_exploration_prompt_includes_exploration_suffix():
    prompt = build_system_prompt(make_plan(), [], exploration=True)
    assert "self-directed exploration" in prompt


def test_empty_plan_notes_no_checks_configured():
    prompt = build_system_prompt(make_plan(checks=[]), [])
    assert "no checks configured" in prompt
