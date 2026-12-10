"""Bootstrap confidence intervals (PLAN.md 5.4: never report a rate without one)."""

from __future__ import annotations

import random


def bootstrap_ci(values: list[float], n_boot: int = 2000, alpha: float = 0.05, seed: int = 0) -> tuple[float, float, float]:
    """Return (mean, low, high) for a list of 0/1 outcomes or other per-item values."""
    if not values:
        return (float("nan"),) * 3
    rng = random.Random(seed)
    n = len(values)
    means = sorted(sum(rng.choices(values, k=n)) / n for _ in range(n_boot))
    lo = means[int(alpha / 2 * n_boot)]
    hi = means[min(n_boot - 1, int((1 - alpha / 2) * n_boot))]
    k = sum(values)
    if set(values) <= {0, 1, 0.0, 1.0} and k in (0, n):
        # The bootstrap collapses to [0, 0] (or [1, 1]) when every outcome is the same;
        # use the exact Clopper-Pearson bound on the open side instead.
        edge = 1 - (alpha / 2) ** (1 / n)
        lo, hi = (0.0, edge) if k == 0 else (1 - edge, 1.0)
    return k / n, lo, hi
