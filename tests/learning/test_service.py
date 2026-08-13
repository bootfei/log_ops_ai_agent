from datetime import datetime

import pytest

from logops.findings.state_machine import apply_verdict
from logops.findings.store import FindingStore
from logops.learning.service import apply_feedback, maybe_promote, record_confirmation
from logops.learning.store import LearningStore
from logops.models.finding import InvestigationVerdict, StopReason
from logops.models.learning import LearningStatus

NOW = datetime.fromisoformat("2026-08-13T00:00:00")


@pytest.fixture
def finding_store(tmp_path):
    return FindingStore(database_url=f"sqlite:///{tmp_path / 'findings.db'}")


@pytest.fixture
def learning_store(tmp_path):
    return LearningStore(database_url=f"sqlite:///{tmp_path / 'learnings.db'}")


def make_verdict(**overrides) -> InvestigationVerdict:
    defaults = dict(
        origin_kind="pattern",
        normalized_signature="pattern-user-cancel",
        scope={"service": "checkout"},
        title="BizException(code=USER_CANCEL)",
        category="p2_anomalous",
        summary="New error code seen 8 times this window.",
        severity_score=3.0,
        evidence_refs=["cluster:def456"],
        stop_reason=StopReason.EXPLAINED,
    )
    defaults.update(overrides)
    return InvestigationVerdict(**defaults)


def test_apply_feedback_creates_active_learning_and_recategorizes_finding(finding_store, learning_store):
    finding = apply_verdict(make_verdict(), finding_store, now=NOW)
    assert finding.category == "p2_anomalous"

    learning = apply_feedback(
        finding.id,
        "benign",
        "USER_CANCEL is a normal business cancellation, not an error.",
        finding_store,
        learning_store,
        now=NOW,
    )

    assert learning.status == LearningStatus.ACTIVE
    assert learning.signature_pattern == finding.normalized_signature
    assert learning.source_finding_id == finding.id

    recategorized = finding_store.get_by_id(finding.id)
    assert recategorized.category == "p3_known_noise"
    assert learning.id in recategorized.applied_learnings


def test_apply_feedback_raises_for_unknown_finding(finding_store, learning_store):
    with pytest.raises(ValueError):
        apply_feedback("does-not-exist", "benign", "n/a", finding_store, learning_store, now=NOW)


def test_find_applicable_matches_signature_and_compatible_scope(finding_store, learning_store):
    finding = apply_verdict(make_verdict(), finding_store, now=NOW)
    apply_feedback(finding.id, "benign", "normal cancellation", finding_store, learning_store, now=NOW)

    matches = learning_store.find_applicable("pattern-user-cancel", {"service": "checkout"})
    assert len(matches) == 1

    no_matches = learning_store.find_applicable("pattern-some-other-signature", {"service": "checkout"})
    assert no_matches == []


def test_find_applicable_respects_narrowed_scope_override(finding_store, learning_store):
    finding = apply_verdict(make_verdict(), finding_store, now=NOW)
    apply_feedback(
        finding.id,
        "authorized",
        "ci-bot key rotation at night is authorized",
        finding_store,
        learning_store,
        now=NOW,
        scope_override={"actor": "ci-bot"},
    )

    assert learning_store.find_applicable("pattern-user-cancel", {"actor": "ci-bot"})
    assert learning_store.find_applicable("pattern-user-cancel", {"actor": "someone-else"}) == []


def _bare_learning(**overrides) -> "Learning":
    from logops.models.learning import Learning

    defaults = dict(
        id="learning-1",
        signature_pattern="pattern-user-cancel",
        scope={},
        semantic="benign",
        rationale="normal cancellation",
        source_finding_id=None,
        created_by="user",
        created_at=NOW,
        status=LearningStatus.ACTIVE,
        confirmed_count=0,
    )
    defaults.update(overrides)
    return Learning(**defaults)


def test_promotion_requires_threshold_confirmations(learning_store):
    from logops.config import settings

    learning = _bare_learning()
    learning_store.upsert(learning)

    for _ in range(settings.promotion_threshold - 1):
        learning = record_confirmation(learning, learning_store)
        assert learning.status == LearningStatus.ACTIVE

    learning = record_confirmation(learning, learning_store)
    assert learning.status == LearningStatus.PROMOTED


def test_maybe_promote_ignores_already_revoked_learning(learning_store):
    learning = _bare_learning(id="learning-2", status=LearningStatus.REVOKED, confirmed_count=999)
    learning_store.upsert(learning)
    result = maybe_promote(learning, learning_store, threshold=1)
    assert result.status == LearningStatus.REVOKED
