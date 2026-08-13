from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Iterable

from logops.models.log import LogRecord, TimeWindow

_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<level>WARN|ERROR|INFO|DEBUG|TRACE|FATAL)?"
    r"\s*(?P<rest>.*)$"
)
_COMPONENT_RE = re.compile(r"^\[(?P<component>[^\]]+)\]\s*(?P<message>.*)$")
_FIELD_RE = re.compile(r"(?P<key>[A-Za-z_][\w.\-]*)=(?P<value>[^\s,]+)")


def _parse_timestamp(raw: str) -> datetime | None:
    text = raw.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def parse_line(raw_line: str) -> LogRecord:
    """Parses one raw log line into a LogRecord. Lines that don't start with a
    recognizable timestamp are still kept (timestamp=None) so callers can
    decide whether to drop or count them, rather than silently losing data."""

    raw = raw_line.rstrip("\n")
    match = _LINE_RE.match(raw)
    if not match:
        return LogRecord(raw=raw, timestamp=None, level=None, fields={})

    timestamp = _parse_timestamp(match.group("ts"))
    level = match.group("level")
    rest = match.group("rest")

    fields: dict[str, str] = {}
    component_match = _COMPONENT_RE.match(rest)
    if component_match:
        fields["component"] = component_match.group("component")
        rest = component_match.group("message")

    for field_match in _FIELD_RE.finditer(rest):
        fields[field_match.group("key")] = field_match.group("value").rstrip(",")

    return LogRecord(raw=raw, timestamp=timestamp, level=level, fields=fields)


class LocalFileLogSource:
    """Reference LogSource: reads one local plain-text log file, one record per
    line. Concrete cloud/ELK/ClickHouse sources implement the same protocol
    later without operators needing to change."""

    def __init__(self, path: str | Path):
        self._path = Path(path)

    def query(
        self, window: TimeWindow, filters: dict[str, str] | None = None
    ) -> Iterable[LogRecord]:
        filters = filters or {}
        with self._path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                if not raw_line.strip():
                    continue
                record = parse_line(raw_line)
                if record.timestamp is None or not window.contains(record.timestamp):
                    continue
                if any(record.fields.get(key) != value for key, value in filters.items()):
                    continue
                yield record
