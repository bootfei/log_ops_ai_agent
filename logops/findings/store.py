from __future__ import annotations

from typing import Iterable

from logops.models.finding import Finding, FindingState
from logops.storage.db import FindingRow, SessionLocal, build_session_factory


def _row_to_finding(row: FindingRow) -> Finding:
    return Finding(
        id=row.id,
        fingerprint=row.fingerprint,
        origin_kind=row.origin_kind,
        normalized_signature=row.normalized_signature,
        title=row.title,
        category=row.category,
        state=FindingState(row.state),
        scope=row.scope or {},
        occurrence_count=row.occurrence_count,
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
        rounds_absent=row.rounds_absent,
        current_evidence=row.current_evidence or [],
        evidence_history=row.evidence_history or [],
        applied_learnings=row.applied_learnings or [],
        severity_score=row.severity_score,
        updated_at=row.updated_at,
    )


class FindingStore:
    """SQLAlchemy-backed CRUD over Finding. Pass `database_url` for an
    isolated store (tests); omit it to use the shared default database."""

    def __init__(self, database_url: str | None = None):
        self._session_factory = (
            build_session_factory(database_url) if database_url else SessionLocal
        )

    def get_by_fingerprint(self, fingerprint: str) -> Finding | None:
        with self._session_factory() as session:
            row = session.query(FindingRow).filter_by(fingerprint=fingerprint).one_or_none()
            return _row_to_finding(row) if row else None

    def get_by_id(self, finding_id: str) -> Finding | None:
        with self._session_factory() as session:
            row = session.get(FindingRow, finding_id)
            return _row_to_finding(row) if row else None

    def upsert(self, finding: Finding) -> None:
        with self._session_factory() as session:
            row = session.get(FindingRow, finding.id)
            if row is None:
                row = FindingRow(id=finding.id)
                session.add(row)
            row.fingerprint = finding.fingerprint
            row.origin_kind = finding.origin_kind
            row.normalized_signature = finding.normalized_signature
            row.title = finding.title
            row.category = finding.category
            row.state = finding.state.value
            row.scope = finding.scope
            row.occurrence_count = finding.occurrence_count
            row.first_seen_at = finding.first_seen_at
            row.last_seen_at = finding.last_seen_at
            row.rounds_absent = finding.rounds_absent
            row.current_evidence = finding.current_evidence
            row.evidence_history = finding.evidence_history
            row.applied_learnings = finding.applied_learnings
            row.severity_score = finding.severity_score
            row.updated_at = finding.updated_at
            session.commit()

    def list_all(self) -> list[Finding]:
        with self._session_factory() as session:
            return [_row_to_finding(row) for row in session.query(FindingRow).all()]

    def list_by_state(self, states: Iterable[FindingState]) -> list[Finding]:
        values = [state.value for state in states]
        with self._session_factory() as session:
            rows = session.query(FindingRow).filter(FindingRow.state.in_(values)).all()
            return [_row_to_finding(row) for row in rows]

    def search(self, query: str | None = None, states: Iterable[FindingState] | None = None) -> list[Finding]:
        """Substring match on title/scope values, used by the Agent's
        search_findings tool to check whether a similar Finding already
        exists before creating a new one."""
        candidates = self.list_by_state(states) if states is not None else self.list_all()
        if not query:
            return candidates
        needle = query.lower()
        return [
            f
            for f in candidates
            if needle in f.title.lower() or any(needle in v.lower() for v in f.scope.values())
        ]
