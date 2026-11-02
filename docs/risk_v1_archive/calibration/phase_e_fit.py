"""Phase E fit core (hand-written, no data access): weighted, L2-penalised, offset logistic regression, w >= 0.

  maximise  sum_i s_i [ y_i * eta_i - log(1 + exp(eta_i)) ]  -  (lam / 2) * (w - w_ref)^2 ,   eta_i = a + w * z_i + off_i
over (a, w) with w >= 0; the intercept a is free and unpenalised. Projected Newton ascent with Armijo backtracking (2 parameters; deviation from plain projected gradient, which converges too slowly
because the problem is ill-conditioned).
"""
import numpy as np


def _loglik_grad(a, w, z, y, off, s, lam, wref):
    eta = a + w * z + off
    # stable log(1+exp(eta))
    ll = np.sum(s * (y * eta - np.logaddexp(0.0, eta))) - 0.5 * lam * (w - wref) ** 2
    p = 0.5 * (1.0 + np.tanh(0.5 * eta))
    r = s * (y - p)
    return ll, np.array([r.sum(), (r * z).sum() - lam * (w - wref)])


def _hess(a, w, z, off, s, lam):
    eta = a + w * z + off
    p = 0.5 * (1.0 + np.tanh(0.5 * eta))
    v = s * p * (1 - p)
    return np.array([[v.sum(), (v * z).sum()], [(v * z).sum(), (v * z * z).sum() + lam]])


def fit(z, y, off, s, lam=0.0, wref=5.8, a0=-4.6, w0=5.8, tol=1e-10, max_iter=500):
    """Projected Newton ascent (2 parameters): the ascent direction is H^-1 g on the free set, a plain gradient step when the
    bound w = 0 is active and the gradient points outward; step length by Armijo backtracking on the penalised log-likelihood.
    Returns dict(a, w, ll, iters, grad_norm, at_bound)."""
    z, y, off, s = (np.asarray(v, float) for v in (z, y, off, s))
    s = s / s.sum()
    a, w = float(a0), float(w0)
    ll, g = _loglik_grad(a, w, z, y, off, s, lam, wref)
    it = 0
    for it in range(1, max_iter + 1):
        free_w = not (w <= 0.0 and g[1] < 0)
        if free_w:
            d = np.linalg.solve(_hess(a, w, z, off, s, lam) + 1e-12 * np.eye(2), g)
        else:
            H = _hess(a, w, z, off, s, lam)
            d = np.array([g[0] / H[0, 0], 0.0])
        gnorm = np.linalg.norm(g if free_w else np.array([g[0], 0.0]))
        if gnorm < tol:
            break
        t = 1.0
        while True:
            a2, w2 = a + t * d[0], max(0.0, w + t * d[1])
            ll2, g2 = _loglik_grad(a2, w2, z, y, off, s, lam, wref)
            if ll2 >= ll + 1e-4 * (g[0] * (a2 - a) + g[1] * (w2 - w)) or t < 1e-12:
                break
            t *= 0.5
        if abs(ll2 - ll) < 1e-16 and t < 1e-12:
            break
        a, w, ll, g = a2, w2, ll2, g2
    free_w = not (w <= 0.0 and g[1] < 0)
    return dict(a=a, w=w, ll=ll, iters=it, grad_norm=float(np.linalg.norm(g if free_w else np.array([g[0], 0.0]))), at_bound=bool(w <= 0.0))


def fit_newton_check(z, y, off, s, lam=0.0, wref=5.8, a0=-4.6, w0=None):
    """Independent solver for the cross-check: scipy L-BFGS-B with bounds (not the same code path). Variables are scaled
    (u = w / 10, objective x 1e3) because the likelihood is very flat in w and an unscaled run stops early (seen on the real table)."""
    from scipy.optimize import minimize
    z, y, off, s = (np.asarray(v, float) for v in (z, y, off, s))
    s = s / s.sum()
    lg = lambda u: _loglik_grad(u[0], 10.0 * u[1], z, y, off, s, lam, wref)
    r = minimize(lambda u: -1e3 * lg(u)[0], [a0, (wref if w0 is None else w0) / 10.0], jac=lambda u: -1e3 * lg(u) [1] * np.array([1.0, 10.0]),
                 method='L-BFGS-B', bounds=[(None, None), (0.0, None)], options=dict(ftol=1e-18, gtol=1e-10, maxiter=500))
    return dict(a=float(r.x[0]), w=float(10.0 * r.x[1]))


def fit_sklearn(z, y, s, lam=0.0, wref=5.8):
    """sklearn cross-check for the zero-offset case. Penalty toward wref via u = w - wref, offset 5.8*z is NOT supported by
    sklearn, so this check requires off == 0 and wref == 0 (or lam == 0)."""
    from sklearn.linear_model import LogisticRegression
    z = np.asarray(z, float).reshape(-1, 1)
    s = np.asarray(s, float)
    s = s / s.sum() * len(s)
    # sklearn minimises  C * sum s_i * loss_i + 0.5 * ||w||^2  ->  lam_eff = 1/C relative to the (normalised) weights
    N = s.sum()
    C = 1.0 / (lam * N) if lam > 0 else 1e12
    m = LogisticRegression(C=C, solver='lbfgs', tol=1e-12, max_iter=100000)
    m.fit(z, np.asarray(y, int), sample_weight=s)
    return dict(a=float(m.intercept_[0]), w=float(m.coef_[0][0]))
