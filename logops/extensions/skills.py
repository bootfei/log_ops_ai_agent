from __future__ import annotations

from typing import Protocol


class Skill(Protocol):
    """Domain knowledge + investigation procedure for one class of problem
    (e.g. "on a DB timeout, check connection pool, slow SQL, DB metrics").
    Not implemented in the MVP — this is the minimum shape so InspectionRunner
    can reference "a Skill applies here" later without a rewrite. A real
    implementation would let `procedure()` get injected into the system
    prompt when `applies_to` matches this round's evidence bundle."""

    name: str

    def applies_to(self, evidence_bundle: dict) -> bool: ...

    def procedure(self) -> str: ...
