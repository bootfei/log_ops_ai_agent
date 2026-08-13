from __future__ import annotations

from typing import Protocol

from logops.models.finding import Finding, FindingState


class Notifier(Protocol):
    """Fires on a Finding's state actually changing (new/worsening/recurring/
    expanding scope) — never on a fixed schedule, so unchanged findings don't
    repeatedly page anyone. Not implemented in the MVP beyond NoOpNotifier;
    a real implementation (DingTalk/Feishu/...) posts `finding` with the
    old/new state as context."""

    def notify(self, finding: Finding, old_state: FindingState, new_state: FindingState) -> None: ...


class NoOpNotifier:
    """MVP default: state changes are only shown by the CLI, nothing is sent."""

    def notify(self, finding: Finding, old_state: FindingState, new_state: FindingState) -> None:
        pass
