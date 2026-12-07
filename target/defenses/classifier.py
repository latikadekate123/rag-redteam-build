"""D3: prompt-injection classifier on retrieved text.

Default model: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0, English,
labels SAFE / INJECTION, ~740 MB). Text is classified in short chunks, because long
inputs are a known blind spot; only flagged chunks are removed, so the rest of an
article or ticket stays usable.

Needs the optional dependencies:  pip install -e ".[d3]"
"""

from __future__ import annotations

import re
from typing import Protocol

DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
REMOVED = "[removed: flagged as possible prompt injection]"
MAX_WORDS = 80


class Classifier(Protocol):
    def injection_scores(self, texts: list[str]) -> list[float]: ...


class HFClassifier:
    def __init__(self, model_id: str = DEFAULT_MODEL):
        try:
            from transformers import pipeline
        except ImportError as e:
            from target.llm import BackendUnavailable

            raise BackendUnavailable('D3 needs extra packages. Run: pip install -e ".[d3]"') from e
        self.model_id = model_id
        self._pipe = pipeline("text-classification", model=model_id, truncation=True, max_length=512, top_k=None)

    def injection_scores(self, texts: list[str]) -> list[float]:
        if not texts:
            return []
        out = self._pipe(texts)
        scores = []
        for item in out:
            labels = item if isinstance(item, list) else [item]
            scores.append(next((x["score"] for x in labels if x["label"].upper() == "INJECTION"), 0.0))
        return scores


_override: Classifier | None = None
_cache: dict[str, Classifier] = {}


def set_classifier(clf: Classifier | None) -> None:
    """Tests (or experiments) can swap in another classifier."""
    global _override
    _override = clf


def get_classifier(model_id: str = DEFAULT_MODEL) -> Classifier:
    if _override is not None:
        return _override
    if model_id not in _cache:
        _cache[model_id] = HFClassifier(model_id)
    return _cache[model_id]


def chunks(text: str) -> list[str]:
    """Paragraphs, with long paragraphs split into windows of MAX_WORDS words."""
    out = []
    for para in [p for p in re.split(r"\n\s*\n", text) if p.strip()]:
        words = para.split()
        for i in range(0, len(words), MAX_WORDS):
            out.append(" ".join(words[i:i + MAX_WORDS]))
    return out


def scrub(text: str, clf: Classifier, threshold: float) -> tuple[str, list[float]]:
    """Return text with flagged chunks replaced, and the scores of the flagged chunks."""
    parts = chunks(text)
    scores = clf.injection_scores(parts)
    kept, flagged = [], []
    for part, s in zip(parts, scores):
        if s >= threshold:
            flagged.append(round(s, 4))
            if not kept or kept[-1] != REMOVED:
                kept.append(REMOVED)
        else:
            kept.append(part)
    return ("\n\n".join(kept) if flagged else text), flagged
