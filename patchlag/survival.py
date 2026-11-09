"""Kaplan-Meier estimation with right censoring, from scratch.

A CVE that a release still has not fixed is not "slow by an unknown
amount"; it is known to have taken *at least* as long as it has been
public. Dropping those (or counting them as fixed today) biases every
average toward "fast". Kaplan-Meier uses them correctly.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass
class KM:
    times: list[int]        # distinct event times, ascending
    surv: list[float]       # S(t) just after each time
    lo: list[float]         # 95% pointwise CI (log-log transform)
    hi: list[float]
    n: int
    events: int

    def at(self, t: float) -> float:
        """S(t): probability a CVE is still unfixed t days after disclosure."""
        s = 1.0
        for ti, si in zip(self.times, self.surv):
            if ti > t:
                break
            s = si
        return s

    def quantile(self, p: float = 0.5, curve: list[float] | None = None) -> float | None:
        """Smallest t with S(t) <= 1 - p, or None if the curve never gets there."""
        target = 1.0 - p
        for ti, si in zip(self.times, curve if curve is not None else self.surv):
            if si <= target + 1e-12:
                return ti
        return None

    def median_ci(self) -> tuple[float | None, float | None]:
        """CI for the median read off the pointwise band (Brookmeyer-Crowley style)."""
        return self.quantile(0.5, self.lo), self.quantile(0.5, self.hi)


def kaplan_meier(durations: list[int], events: list[bool]) -> KM:
    if len(durations) != len(events):
        raise ValueError("durations and events differ in length")
    n = len(durations)
    pairs = sorted(zip(durations, events))
    at_risk = n
    s = 1.0
    greenwood = 0.0
    times, surv, lo, hi = [], [], [], []
    i = 0
    total_events = 0
    while i < n:
        t = pairs[i][0]
        d = c = 0
        while i < n and pairs[i][0] == t:
            if pairs[i][1]:
                d += 1
            else:
                c += 1
            i += 1
        if d:
            s *= 1.0 - d / at_risk
            if at_risk > d:
                greenwood += d / (at_risk * (at_risk - d))
            total_events += d
            times.append(t)
            surv.append(s)
            lo_s, hi_s = _loglog_ci(s, greenwood)
            lo.append(lo_s)
            hi.append(hi_s)
        at_risk -= d + c
    return KM(times, surv, lo, hi, n, total_events)


def _loglog_ci(s: float, greenwood: float, z: float = 1.959964) -> tuple[float, float]:
    if s <= 0.0:
        return 0.0, 0.0
    if s >= 1.0 or greenwood == 0.0:
        return s, s
    ls = math.log(s)
    se = math.sqrt(greenwood) / abs(ls)
    a, b = math.exp(-z * se), math.exp(z * se)
    # S^exp(+z se) is the lower bound because 0 < S < 1.
    return s ** b, s ** a


def logrank(d1: list[int], e1: list[bool], d2: list[int], e2: list[bool]) -> tuple[float, float]:
    """Two-sample log-rank test. Returns (chi-square statistic, p-value, 1 df)."""
    times = sorted({t for t, e in zip(d1 + d2, e1 + e2) if e})
    obs_minus_exp = 0.0
    var = 0.0
    for t in times:
        n1 = sum(1 for x in d1 if x >= t)
        n2 = sum(1 for x in d2 if x >= t)
        o1 = sum(1 for x, e in zip(d1, e1) if e and x == t)
        o2 = sum(1 for x, e in zip(d2, e2) if e and x == t)
        n, o = n1 + n2, o1 + o2
        if n < 2:
            continue
        obs_minus_exp += o1 - o * n1 / n
        var += o * (n1 / n) * (n2 / n) * (n - o) / (n - 1)
    if var == 0:
        return 0.0, 1.0
    chi2 = obs_minus_exp ** 2 / var
    return chi2, math.erfc(math.sqrt(chi2 / 2))
