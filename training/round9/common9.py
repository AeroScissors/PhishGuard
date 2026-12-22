"""Shared by the round 9 scripts: round 8's helpers (which re-export round 6's), with the 1.5% warning rate."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "round8"))
from common8 import B, BLOCK_FPR, CHAR_FEATURE, FEATURE_NAMES, NAMES64, ROOT, W, legit_weights, load, metrics, numpy_char_scores, ranking, thr_at_fpr, warning_threshold, weights, with_char_score  # noqa: E402, F401

WARN_FPR = 0.015  # shape-balanced validation false-warning rate of the warning threshold (round 8: 0.02); the block threshold stays at 0.1%
FRESH = Path(W).parent / "fresh"  # the downloaded PhishTank list and its record
FEED = "https://data.phishtank.com/data/online-valid.csv.gz"  # the endpoint Day 1 used (training/day1/README.md)
SOURCE = "phishtank_today"
