from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from logops.config import settings
from logops.findings.identity import fingerprint
from logops.findings.store import FindingStore
from logops.models.finding import Finding, FindingState, InvestigationVerdict

_WORSENING_SEVERITY_RATIO = 1.5
_EVIDENCE_HISTORY_LIMIT = 25

# Only these scope keys participate in Finding identity. Everything else in
# `scope` (region, version, tenant, ...) is impact detail that can grow over
# a Finding's lifetime without it becoming a "different" issue — e.g. the
# same connection-pool pattern in the same service, later also seen in a
# second region, is a WORSENING of one Finding, not two Findings. A different
# value for an identity key (a different service entirely) is genuinely a
# different Finding.
_IDENTITY_SCOPE_KEYS = ("service",)

_ACTIVE_STATES = (
    FindingState.NEW,
    FindingState.PERSISTING,
    FindingState.WORSENING,
    FindingState.RECURRING,
)


def _identity_scope(scope: dict[str, str]) -> dict[str, str]:
    return {key: value for key, value in scope.items() if key in _IDENTITY_SCOPE_KEYS}


def _scope_expanded(old_scope: dict[str, str], new_scope: dict[str, str]) -> bool:
    return bool(set(new_scope.items()) - set(old_scope.items()))


def apply_verdict(verdict: InvestigationVerdict, store: FindingStore, *, now: datetime) -> Finding:
    """Looks up (or creates) the Finding matching this verdict's identity and
    transitions its state:
      - no existing Finding -> NEW
      - existing, was RESOLVING -> RECURRING (occurrence_count += 1)
      - existing, severity rose past the threshold or scope expanded -> WORSENING
      - existing, otherwise -> PERSISTING
    Always resets rounds_absent to 0, since this verdict just reconfirmed it."""

    fp = fingerprint(verdict.origin_kind, verdict.normalized_signature, _identity_scope(verdict.scope))
    existing = store.get_by_fingerprint(fp)

    if existing is None:
        finding = Finding(
            id=str(uuid4()),
            fingerprint=fp,
            origin_kind=verdict.origin_kind,
            normalized_signature=verdict.normalized_signature,
            title=verdict.title,
            category=verdict.category,
            state=FindingState.NEW,
            scope=verdict.scope,
            occurrence_count=1,
            first_seen_at=now,
            last_seen_at=now,
            rounds_absent=0,
            current_evidence=list(verdict.evidence_refs),
            evidence_history=list(verdict.evidence_refs),
            applied_learnings=[],
            severity_score=verdict.severity_score,
            updated_at=now,
        )
        store.upsert(finding)
        return finding

    if existing.state == FindingState.RESOLVING:
        new_state = FindingState.RECURRING
        occurrence_count = existing.occurrence_count + 1
    elif (
        verdict.severity_score > existing.severity_score * _WORSENING_SEVERITY_RATIO
        or _scope_expanded(existing.scope, verdict.scope)
    ):
        new_state = FindingState.WORSENING
        occurrence_count = existing.occurrence_count
    else:
        new_state = FindingState.PERSISTING
        occurrence_count = existing.occurrence_count

    updated = existing.model_copy(
        update={
            "title": verdict.title,
            "category": verdict.category,
            "state": new_state,
            "scope": {**existing.scope, **verdict.scope},
            "occurrence_count": occurrence_count,
            "last_seen_at": now,
            "rounds_absent": 0,
            "current_evidence": list(verdict.evidence_refs),
            "evidence_history": (existing.evidence_history + list(verdict.evidence_refs))[
                -_EVIDENCE_HISTORY_LIMIT:
            ],
            "severity_score": verdict.severity_score,
            "updated_at": now,
        }
    )
    store.upsert(updated)
    return updated


def mark_absent_findings(
    store: FindingStore, confirmed_fingerprints: set[str], *, now: datetime
) -> list[Finding]:
    """Called once per round after all verdicts are applied: any tracked
    Finding not reconfirmed this round has rounds_absent incremented, and
    transitions to RESOLVING once it crosses the configured threshold. This is
    what lets unchanged findings quietly age out instead of re-alerting
    forever."""

    transitioned = []
    for finding in store.list_by_state(_ACTIVE_STATES):
        if finding.fingerprint in confirmed_fingerprints:
            continue
        rounds_absent = finding.rounds_absent + 1
        new_state = (
            FindingState.RESOLVING
            if rounds_absent >= settings.resolving_after_rounds_absent
            else finding.state
        )
        updated = finding.model_copy(
            update={"rounds_absent": rounds_absent, "state": new_state, "updated_at": now}
        )
        store.upsert(updated)
        transitioned.append(updated)
    return transitioned
