from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class TimeWindow:
    """A half-open time range [start, end) used to bound a single query."""

    start: datetime
    end: datetime
    label: str = "current"

    def contains(self, ts: datetime) -> bool:
        return self.start <= ts < self.end

    def __str__(self) -> str:
        return f"{self.label}[{self.start.isoformat()}..{self.end.isoformat()})"


@dataclass(frozen=True)
class LogRecord:
    """One parsed log line. `fields` holds whatever structured key=value pairs
    (or bracketed component tags) the source parser could pull out — operators
    treat it as an opaque dict of dimension name -> value."""

    raw: str
    timestamp: datetime | None
    level: str | None = None
    fields: dict[str, str] = field(default_factory=dict)
