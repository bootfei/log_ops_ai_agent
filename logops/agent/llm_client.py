from __future__ import annotations

from typing import Protocol


class LLMClient(Protocol):
    """Thin interface so InspectionRunner doesn't depend on the anthropic SDK
    directly — swappable for a fake in tests, or another provider later."""

    def run_tool_loop(self, *, system: str, tools: list, user_message: str, max_iterations: int) -> None: ...


class AnthropicLLMClient:
    """Drives Anthropic's tool_runner as the mechanical tool-calling loop.
    Side effects (recording evidence, collecting verdicts) happen inside the
    tool functions themselves (see logops.agent.tools) via the shared
    EvidenceLog closure — this class only owns talking to the model."""

    def __init__(self, model: str, effort: str, max_tokens: int = 8000):
        import anthropic

        self._client = anthropic.Anthropic()
        self._model = model
        self._effort = effort
        self._max_tokens = max_tokens

    def run_tool_loop(self, *, system: str, tools: list, user_message: str, max_iterations: int) -> None:
        runner = self._client.beta.messages.tool_runner(
            model=self._model,
            max_tokens=self._max_tokens,
            system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            output_config={"effort": self._effort},
            tools=tools,
            messages=[{"role": "user", "content": user_message}],
            max_iterations=max_iterations,
        )
        for _ in runner:
            pass
