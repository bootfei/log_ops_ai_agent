from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = os.environ.get("LOGOPS_DATABASE_URL", "sqlite:///logops.db")
    model: str = os.environ.get("LOGOPS_MODEL", "claude-sonnet-5")
    effort: str = os.environ.get("LOGOPS_EFFORT", "medium")
    max_iterations: int = int(os.environ.get("LOGOPS_MAX_ITERATIONS", "8"))
    explore_max_iterations: int = int(os.environ.get("LOGOPS_EXPLORE_MAX_ITERATIONS", "4"))
    promotion_threshold: int = int(os.environ.get("LOGOPS_PROMOTION_THRESHOLD", "3"))
    resolving_after_rounds_absent: int = int(os.environ.get("LOGOPS_RESOLVING_ROUNDS", "2"))


settings = Settings()
