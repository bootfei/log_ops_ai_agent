from __future__ import annotations

from pydantic import BaseModel

from logops.models.plan import CheckSpec, InspectionPlan


class CustomProbe(BaseModel):
    """A user-supplied investigation requirement in plain language (e.g. "only
    care about fund discrepancies inside the settlement window", "flag
    high-risk ops outside authorized hours"). No UI in the MVP — probes come
    from a config file or CLI flag and are merged into the plan alongside
    system-generated checks."""

    probe_id: str
    description: str
    scope: dict[str, str] | None = None


def merge_probes_into_plan(plan: InspectionPlan, probes: list[CustomProbe]) -> InspectionPlan:
    """Appends each probe as a trusted CheckSpec (custom probes are taken at
    face value — a human wrote them deliberately, so they don't need the
    Learning-style confirmed_count promotion path that system-generated/
    Agent-discovered checks do). Probes already present (by probe_id) are
    left untouched rather than duplicated."""

    existing_probe_ids = {
        check.check_id for check in plan.checks if check.source == "user_probe"
    }
    new_checks = [
        CheckSpec(
            check_id=probe.probe_id,
            kind="custom_probe",
            params={"description": probe.description, "scope": probe.scope or {}},
            validated=True,
            source="user_probe",
        )
        for probe in probes
        if probe.probe_id not in existing_probe_ids
    ]
    if not new_checks:
        return plan
    return plan.model_copy(update={"checks": [*plan.checks, *new_checks], "version": plan.version + 1})
