from datetime import datetime, timedelta

import pytest

from logops.findings.identity import fingerprint
from logops.findings.state_machine import apply_verdict, mark_absent_findings
from logops.findings.store import FindingStore
from logops.models.finding import FindingState, InvestigationVerdict, StopReason

NOW = datetime.fromisoformat("2026-08-13T00:00:00")


@pytest.fixture
def store(tmp_path):
    db_path = tmp_path / "findings_test.db"
    return FindingStore(database_url=f"sqlite:///{db_path}")


def make_verdict(**overrides) -> InvestigationVerdict:
    defaults = dict(
        origin_kind="pattern",
        normalized_signature="pattern-connection-pool-exhausted",
        scope={"service": "payment"},
        title="Connection pool exhausted",
        category="p2_anomalous",
        summary="New pattern seen 5 times this window.",
        severity_score=5.0,
        evidence_refs=["cluster:abc123"],
        stop_reason=StopReason.EXPLAINED,
    )
    defaults.update(overrides)
    return InvestigationVerdict(**defaults)


def test_first_occurrence_creates_new_finding(store):
    finding = apply_verdict(make_verdict(), store, now=NOW)
    assert finding.state == FindingState.NEW
    assert finding.occurrence_count == 1
    assert finding.first_seen_at == NOW
    assert finding.fingerprint == fingerprint("pattern", "pattern-connection-pool-exhausted", {"service": "payment"})


def test_reconfirmation_without_change_transitions_to_persisting(store):
    apply_verdict(make_verdict(), store, now=NOW)
    later = NOW + timedelta(hours=1)
    finding = apply_verdict(make_verdict(severity_score=5.2), store, now=later)
    assert finding.state == FindingState.PERSISTING
    assert finding.rounds_absent == 0
    assert finding.last_seen_at == later


def test_severity_increase_transitions_to_worsening(store):
    apply_verdict(make_verdict(severity_score=5.0), store, now=NOW)
    later = NOW + timedelta(hours=1)
    finding = apply_verdict(make_verdict(severity_score=12.0), store, now=later)
    assert finding.state == FindingState.WORSENING


def test_scope_expansion_transitions_to_worsening(store):
    apply_verdict(make_verdict(scope={"service": "payment"}), store, now=NOW)
    later = NOW + timedelta(hours=1)
    finding = apply_verdict(
        make_verdict(scope={"service": "payment", "region": "us-west"}), store, now=later
    )
    assert finding.state == FindingState.WORSENING
    assert finding.scope == {"service": "payment", "region": "us-west"}


def test_different_scope_creates_a_different_finding(store):
    apply_verdict(make_verdict(scope={"service": "payment"}), store, now=NOW)
    other = apply_verdict(make_verdict(scope={"service": "catalog"}), store, now=NOW)
    assert other.state == FindingState.NEW
    assert len(store.list_all()) == 2


def test_absence_then_resolving_then_recurring(store):
    finding = apply_verdict(make_verdict(), store, now=NOW)
    fp = finding.fingerprint

    round2 = NOW + timedelta(hours=1)
    mark_absent_findings(store, confirmed_fingerprints=set(), now=round2)
    assert store.get_by_fingerprint(fp).rounds_absent == 1
    assert store.get_by_fingerprint(fp).state == FindingState.NEW

    round3 = NOW + timedelta(hours=2)
    mark_absent_findings(store, confirmed_fingerprints=set(), now=round3)
    resolved = store.get_by_fingerprint(fp)
    assert resolved.rounds_absent == 2
    assert resolved.state == FindingState.RESOLVING

    round4 = NOW + timedelta(hours=3)
    recurring = apply_verdict(make_verdict(), store, now=round4)
    assert recurring.state == FindingState.RECURRING
    assert recurring.occurrence_count == 2
    assert recurring.rounds_absent == 0


def test_reconfirmed_finding_is_not_marked_absent(store):
    finding = apply_verdict(make_verdict(), store, now=NOW)
    round2 = NOW + timedelta(hours=1)
    mark_absent_findings(store, confirmed_fingerprints={finding.fingerprint}, now=round2)
    assert store.get_by_fingerprint(finding.fingerprint).rounds_absent == 0
