from __future__ import annotations

from logops.models.learning import Learning, LearningStatus
from logops.storage.db import LearningRow, SessionLocal, build_session_factory


def _row_to_learning(row: LearningRow) -> Learning:
    return Learning(
        id=row.id,
        signature_pattern=row.signature_pattern,
        scope=row.scope or {},
        semantic=row.semantic,
        rationale=row.rationale,
        source_finding_id=row.source_finding_id,
        created_by=row.created_by,
        created_at=row.created_at,
        status=LearningStatus(row.status),
        confirmed_count=row.confirmed_count,
    )


class LearningStore:
    """SQLAlchemy-backed CRUD over Learning. Pass `database_url` for an
    isolated store (tests); omit it to use the shared default database."""

    def __init__(self, database_url: str | None = None):
        self._session_factory = (
            build_session_factory(database_url) if database_url else SessionLocal
        )

    def get_by_id(self, learning_id: str) -> Learning | None:
        with self._session_factory() as session:
            row = session.get(LearningRow, learning_id)
            return _row_to_learning(row) if row else None

    def upsert(self, learning: Learning) -> None:
        with self._session_factory() as session:
            row = session.get(LearningRow, learning.id)
            if row is None:
                row = LearningRow(id=learning.id)
                session.add(row)
            row.signature_pattern = learning.signature_pattern
            row.scope = learning.scope
            row.semantic = learning.semantic
            row.rationale = learning.rationale
            row.source_finding_id = learning.source_finding_id
            row.created_by = learning.created_by
            row.created_at = learning.created_at
            row.status = learning.status.value
            row.confirmed_count = learning.confirmed_count
            session.commit()

    def list_all(self) -> list[Learning]:
        with self._session_factory() as session:
            return [_row_to_learning(row) for row in session.query(LearningRow).all()]

    def find_applicable(self, signature_pattern: str, scope: dict[str, str]) -> list[Learning]:
        """Learnings whose signature matches exactly and whose own scope is
        compatible with (a subset of the values in) the given scope — i.e.
        every key the Learning constrains must agree with the candidate's
        value for that key. Revoked learnings never apply. Rendered into the
        Agent's system prompt each round so known-noise semantics don't need
        re-explaining."""
        applicable = []
        for learning in self.list_all():
            if learning.status == LearningStatus.REVOKED:
                continue
            if learning.signature_pattern != signature_pattern:
                continue
            if all(scope.get(key) == value for key, value in learning.scope.items()):
                applicable.append(learning)
        return applicable
