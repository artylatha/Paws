"""Statistics used in the evaluation (proposal §8.5).

* Wilson score interval (Wilson, 1927) for precision / recall / FPR.
* McNemar's exact test (McNemar, 1947) on paired per-weakness outcomes:
  b = detected by A only, c = detected by B only; under H0 b ~ Bin(b+c, 0.5).
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from scipy.stats import binomtest


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def safe_div(a: float, b: float) -> float:
    return a / b if b else float("nan")


@dataclass
class McNemar:
    b: int           # A detected, B missed
    c: int           # A missed, B detected
    p_value: float
    odds_ratio: float | None

    def describe(self, a: str = "A", b_name: str = "B") -> str:
        orr = "inf" if self.odds_ratio is None else f"{self.odds_ratio:.2f}"
        return (f"{a} only = {self.b}, {b_name} only = {self.c}, exact two-sided "
                f"p = {self.p_value:.4g}, odds ratio b/c = {orr}")


def mcnemar_exact(a_detected: list[bool], b_detected: list[bool]) -> McNemar:
    if len(a_detected) != len(b_detected):
        raise ValueError("paired outcomes must have equal length")
    b = sum(1 for x, y in zip(a_detected, b_detected) if x and not y)
    c = sum(1 for x, y in zip(a_detected, b_detected) if y and not x)
    n = b + c
    p = 1.0 if n == 0 else binomtest(min(b, c), n, 0.5, alternative="two-sided").pvalue
    return McNemar(b, c, float(p), (b / c) if c else None)


def median_iqr(values: list[float]) -> tuple[float, float, float]:
    xs = sorted(values)
    if not xs:
        return (float("nan"),) * 3

    def q(p):
        k = (len(xs) - 1) * p
        lo, hi = math.floor(k), math.ceil(k)
        return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)
    return q(0.5), q(0.25), q(0.75)
