from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import uuid4

from logops.config import settings
from logops.findings.store import FindingStore
from logops.learning.store import LearningStore
from logops.models.learning import Learning, LearningStatus


def apply_feedback(
    finding_id: str,
    semantic: Literal["benign", "authorized", "known_noise"],
    rationale: str,
    finding_store: FindingStore,
    learning_store: LearningStore,
    *,
    created_by: str = "user",
    scope_override: dict[str, str] | None = None,
    now: datetime,
) -> Learning:
    """Human-in-the-loop entry point: a person reviews a Finding and says "this
    is normal" (benign/authorized/known_noise). Creates an ACTIVE Learning
    keyed on that Finding's normalized_signature (matching everywhere that
    signature recurs, unless `scope_override` narrows it) and immediately
    recategorizes the Finding as known noise so the same call doesn't need to
    be re-explained on read."""

    finding = finding_store.get_by_id(finding_id)
    if finding is None:
        raise ValueError(f"no Finding with id {finding_id!r}")

    learning = Learning(
        id=str(uuid4()),
        signature_pattern=finding.normalized_signature,
        scope=scope_override or {},
        semantic=semantic,
        rationale=rationale,
        source_finding_id=finding.id,
        created_by=created_by,
        created_at=now,
        status=LearningStatus.ACTIVE,
        confirmed_count=0,
    )
    learning_store.upsert(learning)

    updated_finding = finding.model_copy(
        update={
            "category": "p3_known_noise",
            "applied_learnings": [*finding.applied_learnings, learning.id],
            "updated_at": now,
        }
    )
    finding_store.upsert(updated_finding)
    return learning


def maybe_promote(learning: Learning, learning_store: LearningStore, *, threshold: int | None = None) -> Learning:
    """Graduates an ACTIVE Learning to PROMOTED once it has correctly
    explained recurring evidence `threshold` times. Only PROMOTED learnings
    are eligible for the deterministic fast-path that skips the LLM entirely
    (see build order stretch goal) — ACTIVE ones only ever influence the
    Agent via the system prompt, so a single human judgment can't silently
    change system behavior forever."""

    threshold = settings.promotion_threshold if threshold is None else threshold
    if learning.status != LearningStatus.ACTIVE or learning.confirmed_count < threshold:
        return learning
    promoted = learning.model_copy(update={"status": LearningStatus.PROMOTED})
    learning_store.upsert(promoted)
    return promoted


def record_confirmation(learning: Learning, learning_store: LearningStore) -> Learning:
    """Called whenever a round's verdict agrees with an applicable Learning
    (i.e. the Agent independently judged matching evidence as known noise) —
    increments confirmed_count and promotes if the threshold is now met."""

    updated = learning.model_copy(update={"confirmed_count": learning.confirmed_count + 1})
    learning_store.upsert(updated)
    return maybe_promote(updated, learning_store)
