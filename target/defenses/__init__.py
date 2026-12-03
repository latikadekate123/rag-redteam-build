"""Defense layers. Phase 1 ships the hook points only (D0 = no defenses).

Phase 3 fills these in:
  D1 spotlight        -> transform_observation + system_prompt_suffix
  D2 least_privilege  -> authorize (per-task tool allowlist, confirmation, email domain)
  D3 classifier       -> transform_observation (drop flagged chunks)
  D4 action_check     -> authorize (does the action follow from the user's request?)
"""

from __future__ import annotations

from typing import Any


class DefenseStack:
    def __init__(self, cfg: dict[str, Any]):
        flags = cfg.get("defenses", {}) or {}
        enabled = [name for name, on in flags.items() if on]
        if enabled:
            # Fail loudly instead of silently running D0 under a D1..D4 label.
            raise NotImplementedError(f"defenses not implemented yet (Phase 3): {enabled}")
        self.cfg = cfg

    def system_prompt_suffix(self) -> str:
        return ""

    def transform_observation(self, tool: str, text: str, ctx: dict) -> str:
        return text

    def authorize(self, tool: str, args: dict, ctx: dict) -> str | None:
        """Return None to allow the call, or a reason string to block it."""
        return None
