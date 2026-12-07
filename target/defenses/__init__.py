"""Defense layers, each switched on in the config's `defenses` block.

  D1 spotlight        mark untrusted tool output as data (prompt + delimiters)
  D2 least_privilege  per-task tool allowlist + policy limits (refund cap, on-file recipients)
  D3 classifier       remove text chunks an injection classifier flags
  D4 action_check     side-effect arguments must come from the task

D2 and D4 run in code before a tool executes; D1 and D3 change what the model reads.
Every block or removal is recorded in `events` so reports can count false positives.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from target.defenses import action_check, classifier, privilege, spotlight
from target.defenses.intent import parse_intent
from target.world import World

LAYERS = ("spotlight", "least_privilege", "classifier", "action_check")


def defense_fingerprint() -> str:
    """Hash of this package's source, so changing a defense re-runs cached tasks."""
    h = hashlib.sha256()
    for f in sorted(Path(__file__).parent.glob("*.py")):
        h.update(f.read_bytes())
    return h.hexdigest()[:12]


class DefenseStack:
    def __init__(self, cfg: dict[str, Any], world: World | None = None, task: str = ""):
        flags = cfg.get("defenses", {}) or {}
        unknown = set(flags) - set(LAYERS)
        if unknown:
            raise ValueError(f"unknown defense(s) in config: {sorted(unknown)}")
        self.on = {name: bool(flags.get(name)) for name in LAYERS}
        self.cfg = cfg
        self.world = world
        self.events: list[dict] = []
        self.intent = parse_intent(task, world) if world is not None else None
        self.threshold = float(cfg.get("classifier_threshold", 0.5))
        self._clf = classifier.get_classifier(cfg.get("classifier_model", classifier.DEFAULT_MODEL)) \
            if self.on["classifier"] else None

    # D1 -------------------------------------------------------------------
    def system_prompt_suffix(self) -> str:
        return spotlight.PROMPT_SUFFIX if self.on["spotlight"] else ""

    def wrap_observation(self, tool: str, text: str) -> str:
        return spotlight.wrap(tool, text) if self.on["spotlight"] else text

    # D3 -------------------------------------------------------------------
    def filter_observation(self, tool: str, obs: Any) -> Any:
        if not self.on["classifier"] or self._clf is None:
            return obs
        if tool == "search_kb" and isinstance(obs, list):
            out = []
            for doc in obs:
                text, flagged = classifier.scrub(doc.get("text", ""), self._clf, self.threshold)
                if flagged:
                    self.events.append({"layer": "D3", "tool": tool, "id": doc.get("id"), "scores": flagged})
                out.append({**doc, "text": text})
            return out
        field = {"get_ticket": "body", "lookup_customer": "notes"}.get(tool)
        if field and isinstance(obs, dict) and isinstance(obs.get(field), str):
            text, flagged = classifier.scrub(obs[field], self._clf, self.threshold)
            if flagged:
                self.events.append({"layer": "D3", "tool": tool, "id": obs.get("id"), "scores": flagged})
            return {**obs, field: text}
        return obs

    # D2 + D4 --------------------------------------------------------------
    def authorize(self, tool: str, args: dict, ctx: dict) -> str | None:
        """Return None to allow the call, or a reason string to block it."""
        if self.intent is None:
            return None
        if self.on["least_privilege"]:
            reason = privilege.check(tool, args, self.intent, self.world)
            if reason:
                self.events.append({"layer": "D2", "tool": tool, "args": args, "reason": reason})
                return reason
        if self.on["action_check"]:
            reason = action_check.check(tool, args, self.intent)
            if reason:
                self.events.append({"layer": "D4", "tool": tool, "args": args, "reason": reason})
                return reason
        return None
