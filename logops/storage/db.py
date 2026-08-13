from __future__ import annotations

from sqlalchemy import JSON, Column, DateTime, Float, Integer, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from logops.config import settings

Base = declarative_base()


class FindingRow(Base):
    __tablename__ = "findings"

    id = Column(String, primary_key=True)
    fingerprint = Column(String, index=True, unique=True, nullable=False)
    origin_kind = Column(String, nullable=False)
    normalized_signature = Column(String, nullable=False)
    title = Column(String, nullable=False)
    category = Column(String, index=True, nullable=False)
    state = Column(String, index=True, nullable=False)
    scope = Column(JSON, nullable=False, default=dict)
    occurrence_count = Column(Integer, nullable=False, default=1)
    first_seen_at = Column(DateTime, nullable=False)
    last_seen_at = Column(DateTime, nullable=False)
    rounds_absent = Column(Integer, nullable=False, default=0)
    current_evidence = Column(JSON, nullable=False, default=list)
    evidence_history = Column(JSON, nullable=False, default=list)
    applied_learnings = Column(JSON, nullable=False, default=list)
    severity_score = Column(Float, nullable=False, default=0.0)
    updated_at = Column(DateTime, nullable=False)


class LearningRow(Base):
    __tablename__ = "learnings"

    id = Column(String, primary_key=True)
    signature_pattern = Column(String, index=True, nullable=False)
    scope = Column(JSON, nullable=False, default=dict)
    semantic = Column(String, nullable=False)
    rationale = Column(String, nullable=False)
    source_finding_id = Column(String, nullable=True)
    created_by = Column(String, nullable=False)
    created_at = Column(DateTime, nullable=False)
    status = Column(String, index=True, nullable=False)
    confirmed_count = Column(Integer, nullable=False, default=0)


class PlanRow(Base):
    __tablename__ = "plans"

    plan_id = Column(String, primary_key=True)
    version = Column(Integer, nullable=False)
    checks = Column(JSON, nullable=False, default=list)
    updated_at = Column(DateTime, nullable=False)


def build_session_factory(database_url: str) -> sessionmaker:
    """Creates an isolated engine bound to `database_url` and ensures the
    schema exists. Stores pass an explicit URL in tests for isolation;
    production code relies on the shared default engine below."""
    engine = create_engine(database_url, future=True)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, future=True, expire_on_commit=False)


SessionLocal = build_session_factory(settings.database_url)
