from __future__ import annotations

from typing import Literal, Protocol

from logops.operators.base import LogSource


class EntityRef(Protocol):
    """One node in the cross-source relationship graph (a service, pod, node,
    Agent thread, ...). Not implemented in the MVP."""

    entity_type: str
    entity_id: str


class EvidenceLocator(Protocol):
    """Relationship + location + field-semantics layer: given an entity, finds
    where its logs/metrics/traces actually live — without requiring the raw
    data to be physically co-located. Not implemented in the MVP; this is the
    minimum shape so a future cross-source investigation step can hop from a
    Finding's scope to a LogSource for a *different* entity than the one the
    current InspectionRunner is already pointed at."""

    def locate(self, entity: EntityRef, kind: Literal["log", "metric", "trace"]) -> LogSource | None: ...
