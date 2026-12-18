"""analysis_timing.py - is each layer's time cost statistically different from no defence?

Reads timing_results.csv (30 runs per configuration) written by benchmark.py."""
import csv
import math
import statistics
from collections import defaultdict

from scipy import stats

PAIRS = [
    ("SQL injection", "no defence", "our DB layer"),
    ("XSS", "no defence", "our app layer"),
    ("Command injection", "no defence", "our OS layer"),
    ("Login", "no defence", "our identity layer"),
]
ALPHA = 0.05 / len(PAIRS)            # Bonferroni: 4 comparisons, so 0.0125 each

data = defaultdict(list)
with open("timing_results.csv", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        data[(row["area"], row["config"])].append(float(row["ms_per_call"]))


def cohens_d(a, b):
    pooled = math.sqrt((statistics.variance(a) + statistics.variance(b)) / 2)
    return (statistics.mean(b) - statistics.mean(a)) / pooled


print(f"{'area':18} {'baseline':>10} {'defended':>10} {'change':>9} "
      f"{'F':>10} {'p (ANOVA)':>11} {'p (Welch)':>11} {'p (MWU)':>10} {'d':>7}  verdict")
for area, base, defended in PAIRS:
    a, b = data[(area, base)], data[(area, defended)]
    f_value, p_anova = stats.f_oneway(a, b)                 # one-way ANOVA, two groups
    p_welch = stats.ttest_ind(a, b, equal_var=False).pvalue  # does not assume equal variance
    p_mwu = stats.mannwhitneyu(a, b).pvalue                  # no normality assumption
    change = 100 * (statistics.mean(b) - statistics.mean(a)) / statistics.mean(a)
    verdict = "significant" if p_welch < ALPHA else "not significant"
    print(f"{area:18} {statistics.mean(a):10.4f} {statistics.mean(b):10.4f} {change:+8.1f}% "
          f"{f_value:10.1f} {p_anova:11.2e} {p_welch:11.2e} {p_mwu:10.2e} "
          f"{cohens_d(a, b):7.2f}  {verdict}")

# Levene test: do the two groups have similar variance? (checks the ANOVA assumption)
print()
print(f"Significance threshold with Bonferroni correction: {ALPHA:.4f}")
print("Levene test for equal variance (p < 0.05 means variances differ):")
for area, base, defended in PAIRS:
    p_levene = stats.levene(data[(area, base)], data[(area, defended)]).pvalue
    print(f"  {area:18} p = {p_levene:.3g}")