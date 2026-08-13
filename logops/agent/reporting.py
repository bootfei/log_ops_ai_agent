from __future__ import annotations

from logops.models.finding import InvestigationVerdict

# Ordered by what a human should look at first, not by the P1/P2/P3 numbering
# itself — matching the STAROps case study's "don't put all red indicators in
# one bucket" layering: anomalies first, then known noise (still worth
# skimming), then confirmed-normal last.
_CATEGORY_SECTIONS = (
    ("p2_anomalous", "P2 - Anomalous (needs attention)"),
    ("p3_known_noise", "P3 - Known noise"),
    ("p1_normal", "P1 - Normal"),
)


def render_round_result(result) -> str:
    """Renders one InspectionRunner round for CLI display: verdicts grouped
    into P2/P3/P1 sections, followed by any Finding state transitions from
    findings that weren't reconfirmed this round."""

    lines: list[str] = []

    if not result.verdicts:
        lines.append("No verdicts submitted this round.")
    else:
        by_category: dict[str, list[InvestigationVerdict]] = {}
        for verdict in result.verdicts:
            by_category.setdefault(verdict.category, []).append(verdict)

        for category, heading in _CATEGORY_SECTIONS:
            verdicts = by_category.get(category)
            if not verdicts:
                continue
            lines.append(f"{heading} ({len(verdicts)})")
            for verdict in verdicts:
                lines.append(f"  - {verdict.title}")
                lines.append(f"    {verdict.summary}")
                if verdict.data_gap_note:
                    lines.append(f"    data gap: {verdict.data_gap_note}")
            lines.append("")

    if result.absent_transitions:
        lines.append("Findings not reconfirmed this round:")
        for finding in result.absent_transitions:
            lines.append(f"  - {finding.title} -> {finding.state.value} (rounds_absent={finding.rounds_absent})")

    return "\n".join(lines).rstrip()
