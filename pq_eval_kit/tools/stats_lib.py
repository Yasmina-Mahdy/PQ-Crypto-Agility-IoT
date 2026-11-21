"""Small, dependency-free statistics used by the kit (no scipy needed)."""
import math, random


def wilson(k, n, z=1.959964):
    """Two-sided Wilson score interval for k successes out of n."""
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def binom_cdf(k, n, p):
    if p <= 0:
        return 1.0
    if p >= 1:
        return 1.0 if k >= n else 0.0
    s, lp, lq = 0.0, math.log(p), math.log1p(-p)
    for i in range(0, k + 1):
        s += math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq)
    return min(1.0, s)


def clopper_pearson_upper(k, n, alpha=0.05):
    """One-sided (1-alpha) upper bound on a rate after k events in n trials. k=0 gives ~3/n at 95%."""
    if n == 0:
        return float("nan")
    if k >= n:
        return 1.0
    lo, hi = k / n, 1.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if binom_cdf(k, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


def mcnemar_exact(b, c):
    """Exact two-sided McNemar p-value. b = A wrong & B right, c = A right & B wrong."""
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * binom_cdf(min(b, c), n, 0.5))


def holm(pvals):
    """Holm-adjusted p-values, same order as given."""
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    adj, running = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvals[i]))
        adj[i] = running
    return adj


def cohen_kappa(a, b):
    """Cohen's kappa for two equal-length label lists."""
    assert len(a) == len(b) and a
    cats = sorted(set(a) | set(b))
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    pe = sum((a.count(c) / n) * (b.count(c) / n) for c in cats)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def weighted_kappa(a, b, order):
    """Quadratic-weighted kappa for an ordinal scale given as an ordered list (e.g. horizon)."""
    idx = {c: i for i, c in enumerate(order)}
    k, n = len(order), len(a)
    O = [[0] * k for _ in range(k)]
    for x, y in zip(a, b):
        O[idx[x]][idx[y]] += 1
    ra = [sum(r) for r in O]
    cb = [sum(O[i][j] for i in range(k)) for j in range(k)]
    num = den = 0.0
    for i in range(k):
        for j in range(k):
            w = ((i - j) ** 2) / ((k - 1) ** 2)
            num += w * O[i][j]
            den += w * ra[i] * cb[j] / n
    return 1.0 if den == 0 else 1 - num / den


def cluster_bootstrap(clusters, stat, reps=2000, seed=7, alpha=0.05):
    """Percentile CI of stat(list_of_items) resampling whole clusters. clusters: list of lists of items."""
    rng = random.Random(seed)
    vals = []
    for _ in range(reps):
        sample = [it for _ in clusters for it in rng.choice(clusters)]
        try:
            vals.append(stat(sample))
        except ZeroDivisionError:
            continue
    vals.sort()
    if not vals:
        return (float("nan"), float("nan"))
    return (vals[int(alpha / 2 * len(vals))], vals[min(len(vals) - 1, int((1 - alpha / 2) * len(vals)))])
