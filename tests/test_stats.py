import math

from evaluation.stats import mcnemar_exact, median_iqr, wilson


def test_wilson_known_values():
    lo, hi = wilson(27, 27)
    assert math.isclose(lo, 0.8754, abs_tol=1e-3) and math.isclose(hi, 1.0)
    lo, hi = wilson(0, 27)
    assert lo == 0.0 and math.isclose(hi, 0.1246, abs_tol=1e-3)


def test_mcnemar_exact():
    t = mcnemar_exact([True] * 10 + [False] * 5, [False] * 10 + [False] * 5)
    assert (t.b, t.c) == (10, 0) and math.isclose(t.p_value, 2 * 0.5 ** 10)
    assert mcnemar_exact([True, False], [True, False]).p_value == 1.0
    # 4-0 discordance can never reach alpha=0.05 (power limit, see docs)
    assert mcnemar_exact([True] * 4, [False] * 4).p_value == 0.125


def test_median_iqr():
    assert median_iqr([1, 2, 3, 4, 5]) == (3, 2, 4)
