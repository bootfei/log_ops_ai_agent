from datetime import datetime

from logops.agent.planner import RoundResult
from logops.agent.reporting import render_round_result
from logops.models.finding import Finding, FindingState, InvestigationVerdict, StopReason

NOW = datetime.fromisoformat("2026-08-13T00:00:00")


def make_verdict(**overrides) -> InvestigationVerdict:
    defaults = dict(
        origin_kind="pattern",
        normalized_signature="sig",
        scope={},
        title="Some pattern",
        category="p2_anomalous",
        summary="Something happened.",
        severity_score=1.0,
        evidence_refs=[],
        stop_reason=StopReason.EXPLAINED,
        data_gap_note=None,
    )
    defaults.update(overrides)
    return InvestigationVerdict(**defaults)


def make_finding(**overrides) -> Finding:
    defaults = dict(
        id="f1",
        fingerprint="fp1",
        origin_kind="pattern",
        normalized_signature="sig",
        title="Some finding",
        category="p2_anomalous",
        state=FindingState.RESOLVING,
        scope={},
        occurrence_count=1,
        first_seen_at=NOW,
        last_seen_at=NOW,
        rounds_absent=2,
        current_evidence=[],
        evidence_history=[],
        applied_learnings=[],
        severity_score=1.0,
        updated_at=NOW,
    )
    defaults.update(overrides)
    return Finding(**defaults)


def test_renders_no_verdicts_message_when_round_is_empty():
    output = render_round_result(RoundResult())
    assert "No verdicts submitted" in output


def test_anomalous_section_appears_before_known_noise_and_normal():
    result = RoundResult(
        verdicts=[
            make_verdict(category="p1_normal", title="Normal thing"),
            make_verdict(category="p3_known_noise", title="Noisy thing"),
            make_verdict(category="p2_anomalous", title="Anomalous thing"),
        ]
    )
    output = render_round_result(result)
    assert output.index("Anomalous thing") < output.index("Noisy thing") < output.index("Normal thing")
    assert "P2 - Anomalous" in output
    assert "P3 - Known noise" in output
    assert "P1 - Normal" in output


def test_data_gap_note_is_shown_when_present():
    result = RoundResult(
        verdicts=[
            make_verdict(
                category="p2_anomalous",
                stop_reason=StopReason.INSUFFICIENT_DATA,
                data_gap_note="missing upstream trace data",
            )
        ]
    )
    output = render_round_result(result)
    assert "data gap: missing upstream trace data" in output


def test_absent_transitions_are_listed():
    result = RoundResult(
        verdicts=[make_verdict()],
        absent_transitions=[make_finding(title="Old pattern that faded")],
    )
    output = render_round_result(result)
    assert "Findings not reconfirmed this round:" in output
    assert "Old pattern that faded -> resolving (rounds_absent=2)" in output
