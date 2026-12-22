"""Shared by the round 8 scripts: round 6's helpers, the feature names with the character score, the warning threshold."""
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "round6"))
from common5 import B, ROOT, W, legit_weights, load, make_split, metrics, ranking, thr_at_fpr, weights  # noqa: E402, F401
from phishguard_detection import FEATURE_NAMES  # noqa: E402
from phishguard_detection.providers.char_model import CHAR_FEATURE  # noqa: E402

NAMES64 = tuple(FEATURE_NAMES) + (CHAR_FEATURE,)
WARN_FPR, BLOCK_FPR = 0.02, 0.001  # shape-balanced validation false-warning rates of the two thresholds


def with_char_score(X, scores):
    """The 64 model inputs, tld_risk_score set to 0 as in round 7 (a constant column, so the model never splits on it)."""
    X = X.copy()
    X[:, FEATURE_NAMES.index("tld_risk_score")] = 0.0
    return np.hstack([X, np.asarray(scores)[:, None]])


def numpy_char_scores(cnn, rows, idx, tag):
    """The character score the server computes (numpy forward pass), for rows `idx`; cached until the CNN is retrained."""
    f = Path(W + f"char_scores_numpy_{tag}.npy")
    if not f.exists():
        np.save(f, cnn.scores(list(rows.char_text.values[idx])))
    return np.load(f)


def warning_threshold(y, p, lw, max_fpr=WARN_FPR):
    """Threshold with the best F1 among those whose shape-balanced false-warning rate is at most max_fpr.
    Placed midway between two distinct scores, so `p >= t` flags exactly the rows above it."""
    order = np.argsort(-p, kind="stable")
    ps, ys, ws = p[order], y[order], lw[order]
    tp, fp = np.cumsum(ys == 1), np.cumsum(ys == 0)
    fpr = np.cumsum(ws * (ys == 0)) / lw[y == 0].sum()
    f1 = 2 * tp / (tp + fp + (y == 1).sum())  # 2TP / (2TP + FP + FN) with FN = positives - TP
    last = np.append(ps[1:] != ps[:-1], False)  # a cut may only fall after the last of equal scores
    ok = last & (fpr <= max_fpr)
    assert ok.any(), "no threshold keeps the false-warning rate under the limit"
    k = int(np.argmax(np.where(ok, f1, -1.0)))
    return float(min(max((ps[k] + ps[k + 1]) / 2, 1e-6), 1 - 1e-6))
