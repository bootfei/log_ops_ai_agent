from __future__ import annotations

import hashlib


def fingerprint(origin_kind: str, normalized_signature: str, scope: dict[str, str]) -> str:
    """Identity for a Finding: same origin + same normalized signature + same
    scope = the same recurring issue. A pattern recurring under a different
    scope (e.g. a different service) is deliberately a different Finding —
    genuine scope growth is expressed as a WORSENING state transition instead,
    see logops.findings.state_machine."""

    scope_part = ",".join(f"{key}={value}" for key, value in sorted(scope.items()))
    payload = f"{origin_kind}|{normalized_signature}|{scope_part}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]
