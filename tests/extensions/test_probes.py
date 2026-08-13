from datetime import datetime

from logops.extensions.probes import CustomProbe, merge_probes_into_plan
from logops.models.plan import InspectionPlan

NOW = datetime.fromisoformat("2026-08-13T00:00:00")


def test_merge_probes_appends_new_checks():
    plan = InspectionPlan(plan_id="p1", version=1, checks=[], updated_at=NOW)
    probe = CustomProbe(probe_id="settlement-window", description="flag fund discrepancies in settlement window")

    updated = merge_probes_into_plan(plan, [probe])

    assert updated.version == 2
    assert len(updated.checks) == 1
    assert updated.checks[0].source == "user_probe"
    assert updated.checks[0].validated is True


def test_merge_probes_is_idempotent_by_probe_id():
    plan = InspectionPlan(plan_id="p1", version=1, checks=[], updated_at=NOW)
    probe = CustomProbe(probe_id="settlement-window", description="flag fund discrepancies")

    once = merge_probes_into_plan(plan, [probe])
    twice = merge_probes_into_plan(once, [probe])

    assert twice is once
    assert len(twice.checks) == 1


def test_merge_probes_with_empty_list_returns_same_plan():
    plan = InspectionPlan(plan_id="p1", version=1, checks=[], updated_at=NOW)
    assert merge_probes_into_plan(plan, []) is plan
