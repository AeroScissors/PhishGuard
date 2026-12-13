"""PhishGuard tree-ensemble format: a data-only JSON file for tree models.

skops refuses scikit-learn's internal tree object (``sklearn.tree._tree.Tree``)
under its default trusted types, and PhishGuard does not widen that list. Tree
models from scikit-learn are therefore exported to this format instead: plain
JSON numbers (node children, split feature, threshold and node value), read
without importing scikit-learn or running any code from the file. Inference
and explanations are computed here, in plain Python.

Supported models (exported by ``tree_export.export_sklearn_tree_model``):

* ``decision_tree``, ``random_forest``, ``extra_trees``: the phishing
  probability is the mean of the trees' leaf probabilities;
* ``gradient_boosting`` (scikit-learn ``GradientBoostingClassifier``, binary):
  the log-odds are ``base_value + learning_rate * sum(leaf values)`` and the
  probability is their logistic function.

Explanations are per-link path contributions (the Saabas method): walking each
tree from the root to the leaf this link reaches, the change in node value at
each split is credited to the feature that split. Bias plus the contributions
equals the model's output for this link exactly (probability for forests,
log-odds for gradient boosting). They are not SHAP values.

File layout::

    {"format": "phishguard-tree-ensemble", "format_version": 1,
     "kind": "random_forest", "n_features": 35, "feature_names": [...],
     "base_value": 0.0, "learning_rate": 1.0, "input_precision": "float32",
     "trees": [{"children_left": [...], "children_right": [...],
                "feature": [...], "threshold": [...], "value": [...]}]}

``input_precision`` is ``float32`` for scikit-learn trees, which compare
feature values after converting them to 32-bit floats; PhishGuard does the
same so that splits fall exactly as in training.

A leaf has ``children_left == children_right == -1``. Every child index must be
greater than its parent's index, so a tree cannot loop.
"""

from __future__ import annotations

import json
import math
import struct
from dataclasses import dataclass
from pathlib import Path

from ..schema import known_feature_sets

TREE_FORMAT = "phishguard-tree-ensemble"
TREE_FORMAT_VERSION = 1
FOREST_KINDS = ("decision_tree", "random_forest", "extra_trees")
BOOSTED_KINDS = ("gradient_boosting",)
KINDS = FOREST_KINDS + BOOSTED_KINDS
MAX_TREES = 5_000
MAX_TOTAL_NODES = 5_000_000
MAX_FILE_BYTES = 256 * 1024 * 1024


class TreeFormatError(ValueError):
    pass


@dataclass(frozen=True)
class _Tree:
    left: tuple[int, ...]
    right: tuple[int, ...]
    feature: tuple[int, ...]
    threshold: tuple[float, ...]
    value: tuple[float, ...]


def _finite(x, what: str) -> float:
    if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x):
        raise TreeFormatError(f"{what} must be a finite number")
    return float(x)


def _int(x, what: str) -> int:
    if isinstance(x, bool) or not isinstance(x, int):
        raise TreeFormatError(f"{what} must be an integer")
    return x


def _parse_tree(raw: dict, i: int, n_features: int, probability_values: bool) -> _Tree:
    if not isinstance(raw, dict):
        raise TreeFormatError(f"tree {i} must be an object")
    try:
        cols = [raw[k] for k in ("children_left", "children_right", "feature", "threshold", "value")]
    except KeyError as exc:
        raise TreeFormatError(f"tree {i} is missing {exc}") from None
    if not all(isinstance(c, list) for c in cols):
        raise TreeFormatError(f"tree {i}: node fields must be lists")
    n = len(cols[0])
    if n == 0 or any(len(c) != n for c in cols):
        raise TreeFormatError(f"tree {i}: node lists must be non-empty and of equal length")
    left = tuple(_int(v, f"tree {i} children_left") for v in cols[0])
    right = tuple(_int(v, f"tree {i} children_right") for v in cols[1])
    feature = tuple(_int(v, f"tree {i} feature") for v in cols[2])
    threshold = tuple(_finite(v, f"tree {i} threshold") for v in cols[3])
    value = tuple(_finite(v, f"tree {i} value") for v in cols[4])
    for node in range(n):
        lc, rc = left[node], right[node]
        if lc == -1 and rc == -1:
            continue
        if not (node < lc < n and node < rc < n):
            raise TreeFormatError(f"tree {i} node {node}: children must point forward inside the tree")
        if not 0 <= feature[node] < n_features:
            raise TreeFormatError(f"tree {i} node {node}: split feature out of range")
    if probability_values and any(not 0.0 <= v <= 1.0 for v in value):
        raise TreeFormatError(f"tree {i}: node values must be probabilities between 0 and 1")
    return _Tree(left, right, feature, threshold, value)


class TreeEnsembleModel:
    """Inference and per-link explanations for a parsed tree-ensemble file."""

    def __init__(self, kind: str, trees: list[_Tree], base_value: float, learning_rate: float,
                 float32_inputs: bool = False, feature_names: tuple[str, ...] | None = None) -> None:
        from ..schema import FEATURE_NAMES

        self.feature_names = tuple(feature_names) if feature_names is not None else FEATURE_NAMES
        self.kind = kind
        self.float32_inputs = float32_inputs
        self.trees = trees
        self.base_value = base_value
        self.learning_rate = learning_rate
        self.output_space = "probability" if kind in FOREST_KINDS else "log_odds"

    @classmethod
    def from_file(cls, path: Path) -> "TreeEnsembleModel":
        if path.stat().st_size > MAX_FILE_BYTES:
            raise TreeFormatError("tree model file is larger than the allowed maximum")
        return cls.from_bytes(path.read_bytes())

    @classmethod
    def from_bytes(cls, data: bytes) -> "TreeEnsembleModel":
        if len(data) > MAX_FILE_BYTES:
            raise TreeFormatError("tree model file is larger than the allowed maximum")
        try:
            raw = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise TreeFormatError(f"tree model file is not valid JSON: {exc}") from exc
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict) -> "TreeEnsembleModel":
        if not isinstance(raw, dict) or raw.get("format") != TREE_FORMAT:
            raise TreeFormatError(f"not a {TREE_FORMAT} file")
        if raw.get("format_version") != TREE_FORMAT_VERSION:
            raise TreeFormatError(f"unsupported tree format_version (expected {TREE_FORMAT_VERSION})")
        kind = raw.get("kind")
        if kind not in KINDS:
            raise TreeFormatError(f"unsupported model kind {kind!r} (supported: {', '.join(KINDS)})")
        names = raw.get("feature_names")
        if (not isinstance(names, list) or tuple(names) not in known_feature_sets()
                or raw.get("n_features") != len(names)):
            raise TreeFormatError("tree model features do not match a feature schema this server supports")
        trees_raw = raw.get("trees")
        if not isinstance(trees_raw, list) or not 1 <= len(trees_raw) <= MAX_TREES:
            raise TreeFormatError(f"trees must be a list of 1 to {MAX_TREES} trees")
        if kind == "decision_tree" and len(trees_raw) != 1:
            raise TreeFormatError("a decision_tree has exactly one tree")
        total = sum(len(t.get("value", [])) if isinstance(t, dict) else 0 for t in trees_raw)
        if total > MAX_TOTAL_NODES:
            raise TreeFormatError("tree model has more nodes than the allowed maximum")
        trees = [_parse_tree(t, i, len(names), kind in FOREST_KINDS) for i, t in enumerate(trees_raw)]
        base = _finite(raw.get("base_value", 0.0), "base_value")
        lr = _finite(raw.get("learning_rate", 1.0), "learning_rate")
        if kind in FOREST_KINDS and (base != 0.0 or lr != 1.0):
            raise TreeFormatError("forest models must have base_value 0 and learning_rate 1")
        if kind in BOOSTED_KINDS and not 0 < lr <= 10:
            raise TreeFormatError("learning_rate must be between 0 and 10")
        precision = raw.get("input_precision", "float64")
        if precision not in ("float32", "float64"):
            raise TreeFormatError("input_precision must be float32 or float64")
        return cls(kind, trees, base, lr, precision == "float32", tuple(names))

    def _inputs(self, x: list[float]) -> list[float]:
        # A model trained on an older schema reads the first n values (the
        # schema only ever appends features).
        if len(x) < len(self.feature_names):
            raise TreeFormatError("wrong number of features")
        x = x[: len(self.feature_names)]
        if not self.float32_inputs:
            return [float(v) for v in x]
        out = []
        for v in x:
            try:
                out.append(struct.unpack("f", struct.pack("f", float(v)))[0])
            except OverflowError:
                out.append(math.copysign(math.inf, v))
        return out

    @staticmethod
    def _path(tree: _Tree, x: list[float]) -> list[int]:
        node, path = 0, [0]
        while tree.left[node] != -1:
            node = tree.left[node] if x[tree.feature[node]] <= tree.threshold[node] else tree.right[node]
            path.append(node)
        return path

    def _raw(self, x: list[float]) -> float:
        total = 0.0
        for t in self.trees:
            total += t.value[self._path(t, x)[-1]]
        if self.kind in FOREST_KINDS:
            return total / len(self.trees)
        return self.base_value + self.learning_rate * total

    def predict_proba(self, x: list[float]) -> float:
        raw = self._raw(self._inputs(x))
        if self.kind in FOREST_KINDS:
            return min(1.0, max(0.0, raw))
        return 1.0 / (1.0 + math.exp(-raw)) if raw >= -700 else 0.0

    def contributions(self, x: list[float]) -> tuple[float, list[float]]:
        """(bias, per-feature contributions) in the model's output space."""
        x = self._inputs(x)
        contrib = [0.0] * len(self.feature_names)
        bias = 0.0
        for t in self.trees:
            path = self._path(t, x)
            bias += t.value[0]
            for parent, child in zip(path, path[1:], strict=False):
                contrib[t.feature[parent]] += t.value[child] - t.value[parent]
        if self.kind in FOREST_KINDS:
            n = len(self.trees)
            return bias / n, [c / n for c in contrib]
        lr = self.learning_rate
        return self.base_value + lr * bias, [c * lr for c in contrib]
