"""Statistics: metrics, confidence intervals and significance tests.

Every test returns a dictionary with the same shape::

    {test, statistic, p_value, df, n, assumptions: [{name, met, detail}],
     valid, verdict, note}

``verdict`` is one of ``significant``, ``not_significant`` or
``insufficient_data``. A test whose assumptions are not met never returns
``significant`` or ``not_significant``: with too few observations "no
significant difference" would be read as evidence of no difference, which it
is not.

Unit of analysis throughout: one *execution* (experiment x run x profile).
Event counts are never passed to these functions as detection counts.
"""

from __future__ import annotations

import math
from typing import Any, Sequence

from scipy import stats as sps

ALPHA = 0.05
MIN_EXPECTED_CELL = 5.0      # Cochran's rule for chi-squared
MIN_FRIEDMAN_BLOCKS = 5
MIN_COCHRAN_INFORMATIVE = 4  # blocks that are neither all-0 nor all-1


def _r(x: float | None, nd: int = 4) -> float | None:
    if x is None or isinstance(x, bool):
        return x
    if math.isnan(x):
        return None
    if math.isinf(x):
        return None            # not representable in JSON; callers that need it report "infinite" explicitly
    return round(float(x), nd)


# ---------------------------------------------------------------------------
# Proportions and intervals
# ---------------------------------------------------------------------------
def wilson_ci(successes: int, n: int, confidence: float = 0.95) -> tuple[float, float] | None:
    if n <= 0:
        return None
    z = sps.norm.ppf(1 - (1 - confidence) / 2)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def clopper_pearson_ci(successes: int, n: int, confidence: float = 0.95) -> tuple[float, float] | None:
    """Exact binomial interval. Conservative; preferred here because n is small."""
    if n <= 0:
        return None
    a = 1 - confidence
    lo = 0.0 if successes == 0 else float(sps.beta.ppf(a / 2, successes, n - successes + 1))
    hi = 1.0 if successes == n else float(sps.beta.ppf(1 - a / 2, successes + 1, n - successes))
    return (lo, hi)


def proportion(successes: int, n: int, label: str = "") -> dict[str, Any]:
    """A rate with its sample size and both intervals. Undefined (None) when n = 0."""
    if n <= 0:
        return {"label": label, "successes": successes, "n": n, "rate": None, "ci_exact": None, "ci_wilson": None,
                "note": "Undefined: no observations in the denominator."}
    cp, w = clopper_pearson_ci(successes, n), wilson_ci(successes, n)
    note = ""
    if n < 10:
        note = f"n = {n}: the interval is wide and the point estimate should not be quoted without it."
    return {"label": label, "successes": successes, "n": n, "rate": _r(successes / n),
            "ci_exact": [_r(cp[0]), _r(cp[1])], "ci_wilson": [_r(w[0]), _r(w[1])], "note": note}


def confusion_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    """All ratio metrics with denominators and exact 95 % intervals."""
    pos, neg, total = tp + fn, tn + fp, tp + fp + tn + fn
    precision = proportion(tp, tp + fp, "precision")
    recall = proportion(tp, pos, "recall")
    specificity = proportion(tn, neg, "specificity")
    fpr = proportion(fp, neg, "false_positive_rate")
    accuracy = proportion(tp + tn, total, "accuracy")
    p, r = precision["rate"], recall["rate"]
    f1 = None if p is None or r is None or (p + r) == 0 else _r(2 * p * r / (p + r))
    majority = None if total == 0 else _r(max(pos, neg) / total)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn, "positives": pos, "negatives": neg, "n": total,
        "precision": precision, "recall": recall, "specificity": specificity, "false_positive_rate": fpr,
        "f1": f1, "accuracy": accuracy, "detection_coverage": recall,
        "class_balance": {"positives": pos, "negatives": neg, "majority_class_accuracy": majority},
        "accuracy_caveat": ("Accuracy is reported last. A detector that never fires would score "
                            f"{majority} on this sample." if majority is not None else ""),
    }


def _result(test: str, statistic: float | None, p: float | None, df: int | None, n: int,
            assumptions: list[dict[str, Any]], note: str = "", extra: dict[str, Any] | None = None) -> dict[str, Any]:
    valid = all(a["met"] for a in assumptions) and p is not None and not (isinstance(p, float) and math.isnan(p))
    verdict = "insufficient_data" if not valid else ("significant" if p < ALPHA else "not_significant")
    out = {"test": test, "statistic": _r(statistic), "p_value": _r(p), "df": df, "n": n, "alpha": ALPHA,
           "assumptions": assumptions, "valid": valid, "verdict": verdict, "note": note}
    if extra:
        out.update(extra)
    return out


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def chi_squared(table: Sequence[Sequence[int]], labels: Sequence[str] | None = None) -> dict[str, Any]:
    """Pearson chi-squared test of independence on an r x c contingency table."""
    rows = [list(map(int, r)) for r in table]
    n = sum(map(sum, rows))
    col = [sum(r[j] for r in rows) for j in range(len(rows[0]))] if rows else []
    live_rows = [r for r in rows if sum(r) > 0]
    live_cols = [j for j, c in enumerate(col) if c > 0]
    assumptions = [{"name": "independent observations", "met": True,
                    "detail": "Caller's responsibility: each execution must appear in exactly one cell."}]
    if len(live_rows) < 2 or len(live_cols) < 2:
        assumptions.append({"name": "at least two non-empty rows and columns", "met": False,
                            "detail": "The table is degenerate; there is nothing to compare."})
        return _result("chi_squared", None, None, None, n, assumptions, "Degenerate table.", {"table": rows, "labels": list(labels or [])})
    t = [[r[j] for j in live_cols] for r in live_rows]
    chi2, p, df, expected = sps.chi2_contingency(t, correction=False)
    min_exp = float(expected.min())
    assumptions.append({"name": f"all expected counts >= {MIN_EXPECTED_CELL:g}", "met": min_exp >= MIN_EXPECTED_CELL,
                        "detail": f"Smallest expected count is {min_exp:.2f}."})
    k = min(len(t), len(t[0]))
    v = math.sqrt(chi2 / (n * (k - 1))) if n and k > 1 else None
    return _result("chi_squared", chi2, p, int(df), n, assumptions,
                   "" if min_exp >= MIN_EXPECTED_CELL else "Chi-squared approximation is unreliable at these counts; use Fisher's exact test for 2x2 tables.",
                   {"table": rows, "labels": list(labels or []), "cramers_v": _r(v), "min_expected": _r(min_exp, 3)})


def fisher_exact(a: int, b: int, c: int, d: int, labels: Sequence[str] | None = None) -> dict[str, Any]:
    """Fisher's exact test on [[a, b], [c, d]] (two-sided).

    Exact at any sample size, so the p-value is always valid; what small samples
    lose is power. ``min_p`` is the smallest p-value this table's margins could
    ever produce: if it is not below alpha the test could not have rejected.
    """
    n = a + b + c + d
    assumptions = [{"name": "independent observations", "met": True,
                    "detail": "Each execution appears in exactly one cell."}]
    if n == 0 or (a + b) == 0 or (c + d) == 0:
        assumptions.append({"name": "both groups non-empty", "met": False, "detail": "A group has no observations."})
        return _result("fisher_exact", None, None, None, n, assumptions, "Empty group.", {"table": [[a, b], [c, d]]})
    odds, p = sps.fisher_exact([[a, b], [c, d]])
    odds, p = float(odds), float(p)
    r1, r2, c1 = a + b, c + d, a + c
    lo, hi = max(0, c1 - r2), min(r1, c1)
    min_p = min(float(sps.fisher_exact([[x, r1 - x], [c1 - x, r2 - (c1 - x)]])[1]) for x in range(lo, hi + 1))
    assumptions.append({"name": "able to reach alpha with these margins", "met": min_p < ALPHA,
                        "detail": f"Smallest attainable p-value is {min_p:.4f}."})
    return _result("fisher_exact", None if (math.isinf(odds) or math.isnan(odds)) else odds, p, None, n, assumptions,
                   "" if min_p < ALPHA else "With these group sizes no outcome could be significant; the test is uninformative.",
                   {"table": [[a, b], [c, d]], "labels": list(labels or []),
                    "odds_ratio": None if math.isnan(odds) else ("infinite" if math.isinf(odds) else _r(odds)),
                    "min_attainable_p": _r(min_p)})


def mcnemar_exact(b: int, c: int) -> dict[str, Any]:
    """Exact McNemar test for paired binary outcomes.

    ``b`` = pairs detected under condition 1 only, ``c`` = under condition 2 only.
    Appropriate for comparing two profiles scored on the same executions.
    """
    n = b + c
    assumptions = [{"name": "paired observations", "met": True, "detail": "Same executions scored under both conditions."}]
    if n == 0:
        assumptions.append({"name": "at least one discordant pair", "met": False,
                            "detail": "Both conditions gave identical outcomes on every pair."})
        return _result("mcnemar_exact", None, None, None, 0, assumptions,
                       "No discordant pairs: outcomes are identical, and no test is needed or possible.",
                       {"discordant": [b, c]})
    p = min(1.0, float(sps.binomtest(min(b, c), n, 0.5).pvalue))
    min_p = 2 * 0.5 ** n if n > 0 else 1.0
    assumptions.append({"name": "able to reach alpha with this many discordant pairs", "met": min(1.0, min_p) < ALPHA,
                        "detail": f"{n} discordant pair(s); smallest attainable p-value is {min(1.0, min_p):.4f} (needs at least 6)."})
    return _result("mcnemar_exact", float(min(b, c)), p, None, n, assumptions, "", {"discordant": [b, c]})


def cochrans_q(matrix: Sequence[Sequence[int]]) -> dict[str, Any]:
    """Cochran's Q for k related binary samples. Rows = blocks (executions), columns = conditions (runs)."""
    m = [list(map(int, r)) for r in matrix]
    b = len(m)
    k = len(m[0]) if m else 0
    assumptions = []
    if b == 0 or k < 2:
        assumptions.append({"name": "at least two conditions and one block", "met": False, "detail": f"{b} block(s), {k} condition(s)."})
        return _result("cochrans_q", None, None, None, b, assumptions, "Nothing to compare.")
    if any(len(r) != k or any(v not in (0, 1) for v in r) for r in m):
        raise ValueError("Cochran's Q needs a complete binary matrix.")
    informative = sum(1 for r in m if 0 < sum(r) < k)
    col = [sum(r[j] for r in m) for j in range(k)]
    row = [sum(r) for r in m]
    total = sum(row)
    denom = k * total - sum(x * x for x in row)
    assumptions.append({"name": "complete blocks", "met": True, "detail": f"{b} block(s) x {k} condition(s), no missing cells."})
    assumptions.append({"name": f"at least {MIN_COCHRAN_INFORMATIVE} informative blocks", "met": informative >= MIN_COCHRAN_INFORMATIVE,
                        "detail": f"{informative} block(s) differ across conditions; blocks that are all 0 or all 1 carry no information."})
    extra = {"blocks": b, "conditions": k, "informative_blocks": informative, "column_totals": col}
    if denom == 0:
        return _result("cochrans_q", 0.0, None, k - 1, b, assumptions,
                       "Every block has the same outcome under all conditions. Q is degenerate (0/0): the data show "
                       "no variation, which is agreement by construction of the sample, not a test result.", extra)
    q = (k - 1) * (k * sum(c * c for c in col) - total * total) / denom
    p = float(sps.chi2.sf(q, k - 1))
    return _result("cochrans_q", q, p, k - 1, b, assumptions, "", extra)


def friedman(matrix: Sequence[Sequence[float]]) -> dict[str, Any]:
    """Friedman test. Rows = blocks, columns = conditions (>= 3)."""
    m = [list(map(float, r)) for r in matrix]
    b = len(m)
    k = len(m[0]) if m else 0
    assumptions = [
        {"name": "at least three conditions", "met": k >= 3, "detail": f"{k} condition(s)."},
        {"name": f"at least {MIN_FRIEDMAN_BLOCKS} blocks", "met": b >= MIN_FRIEDMAN_BLOCKS,
         "detail": f"{b} block(s). The chi-squared approximation needs more; with fewer the p-value is not meaningful."},
    ]
    extra = {"blocks": b, "conditions": k}
    if k < 3 or b < 2:
        return _result("friedman", None, None, None, b, assumptions, "Too few blocks or conditions.", extra)
    if all(len(set(r)) == 1 for r in m):
        return _result("friedman", 0.0, None, k - 1, b, assumptions + [
            {"name": "variation within blocks", "met": False, "detail": "Every block is constant across conditions."}],
            "No variation to rank.", extra)
    stat, p = sps.friedmanchisquare(*[[r[j] for r in m] for j in range(k)])
    return _result("friedman", float(stat), float(p), k - 1, b, assumptions, "", extra)


def rule_of_three(n: int) -> float | None:
    """Upper 95 % bound on a rate when 0 of n were observed."""
    return None if n <= 0 else _r(min(1.0, 3.0 / n))


def summarise(values: Sequence[float]) -> dict[str, Any]:
    v = sorted(float(x) for x in values)
    n = len(v)
    if n == 0:
        return {"n": 0, "mean": None, "median": None, "min": None, "max": None, "sd": None}
    mean = sum(v) / n
    med = v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2
    sd = math.sqrt(sum((x - mean) ** 2 for x in v) / (n - 1)) if n > 1 else None
    return {"n": n, "mean": _r(mean, 2), "median": _r(med, 2), "min": _r(v[0], 2), "max": _r(v[-1], 2), "sd": _r(sd, 2)}
