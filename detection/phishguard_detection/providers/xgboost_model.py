"""XGBoost models in XGBoost's own JSON format.

The file is XGBoost's documented JSON model format (``Booster.save_model`` to a
``.json`` path): trees and parameters as data, with no Python objects. Before
XGBoost reads it, PhishGuard parses it with the standard JSON parser and
checks that it is a binary logistic tree model (``binary:logistic``,
``gbtree``) on the features of a supported schema version (1.0.0: 35, 1.1.0: 63), in
schema order, within size
limits. Pickled boosters and XGBoost's binary formats are refused.

Explanations are XGBoost's exact TreeSHAP contributions
(``pred_contribs=True``), in log-odds: the bias plus the contributions equals
the model's log-odds for this link.
"""

from __future__ import annotations

import json
import math
import threading
from pathlib import Path

from ..schema import FEATURE_NAMES, known_feature_sets

MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TREES = 20_000


class XGBoostFormatError(ValueError):
    pass


def _allowed_names(extra_feature: str | None) -> tuple[tuple[str, ...], ...]:
    # Only the stacked format (see char_model.py) adds one trailing input, to the current schema's names.
    return known_feature_sets() if extra_feature is None else (FEATURE_NAMES + (extra_feature,),)


def check_xgboost_json(data: bytes, extra_feature: str | None = None) -> dict:
    """Checks the model's structure without XGBoost; returns a short summary."""
    if len(data) > MAX_FILE_BYTES:
        raise XGBoostFormatError("XGBoost model file is larger than the allowed maximum")
    if not data.lstrip()[:1] == b"{":
        raise XGBoostFormatError("XGBoost models must be saved as JSON (binary and pickle formats are refused)")
    try:
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise XGBoostFormatError(f"XGBoost model file is not valid JSON: {exc}") from exc
    learner = raw.get("learner") if isinstance(raw, dict) else None
    if not isinstance(learner, dict):
        raise XGBoostFormatError("not an XGBoost JSON model (no learner)")
    objective = (learner.get("objective") or {}).get("name")
    if objective != "binary:logistic":
        raise XGBoostFormatError(f"objective must be binary:logistic, got {objective!r}")
    booster = learner.get("gradient_booster") or {}
    if booster.get("name") != "gbtree":
        raise XGBoostFormatError(f"booster must be gbtree, got {booster.get('name')!r}")
    params = learner.get("learner_model_param") or {}
    names = learner.get("feature_names")
    if not isinstance(names, list) or tuple(names) not in _allowed_names(extra_feature):
        raise XGBoostFormatError("model feature_names must be the feature names of a supported schema version, in schema order")
    if str(params.get("num_feature")) != str(len(names)):
        raise XGBoostFormatError(f"model expects {params.get('num_feature')} features, its feature_names list {len(names)}")
    if str(params.get("num_class", "0")) not in ("0", "1") or str(params.get("num_target", "1")) != "1":
        raise XGBoostFormatError("only binary single-output models are supported")
    trees = ((booster.get("model") or {}).get("trees"))
    if not isinstance(trees, list) or not 1 <= len(trees) <= MAX_TREES:
        raise XGBoostFormatError(f"model must have 1 to {MAX_TREES} trees")
    return {"trees": len(trees), "xgboost_version": raw.get("version")}


class XGBoostModel:
    def __init__(self, booster) -> None:
        self._booster = booster
        self.feature_names = tuple(booster.feature_names)
        self._lock = threading.Lock()
        self.output_space = "log_odds"
        self.kind = "xgboost"

    @classmethod
    def from_file(cls, path: Path) -> "XGBoostModel":
        if path.suffix != ".json":
            raise XGBoostFormatError("XGBoost models must be saved as .json (binary and pickle formats are refused)")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise XGBoostFormatError("XGBoost model file is larger than the allowed maximum")
        return cls.from_bytes(path.read_bytes())

    @classmethod
    def from_bytes(cls, data: bytes, extra_feature: str | None = None) -> "XGBoostModel":
        check_xgboost_json(data, extra_feature)
        try:
            import xgboost as xgb
        except ImportError as exc:  # pragma: no cover - depends on optional extras
            raise XGBoostFormatError("xgboost is not installed; install phishguard-detection[xgboost]") from exc
        booster = xgb.Booster()
        try:
            # The bytes already passed the JSON checks above; XGBoost reads them from memory.
            booster.load_model(bytearray(data))
        except Exception as exc:  # noqa: BLE001 - XGBoost raises its own error type
            raise XGBoostFormatError(f"XGBoost could not load the model: {exc}") from exc
        booster.set_param({"nthread": 1})
        if booster.feature_names is None or tuple(booster.feature_names) not in _allowed_names(extra_feature):
            raise XGBoostFormatError("loaded model's feature names do not match the schema")
        return cls(booster)

    def _dmatrix(self, x: list[float]):
        import numpy as np
        import xgboost as xgb

        names = self.feature_names
        if len(x) < len(names):
            raise XGBoostFormatError("wrong number of features")
        # A model trained on an older schema reads the first n values.
        return xgb.DMatrix(np.asarray([x[: len(names)]], dtype=np.float64), feature_names=list(names))

    def predict_proba(self, x: list[float]) -> float:
        with self._lock:
            p = float(self._booster.predict(self._dmatrix(x), validate_features=True)[0])
        if not math.isfinite(p):
            raise XGBoostFormatError("model returned a non-finite probability")
        return p

    def contributions(self, x: list[float]) -> tuple[float, list[float]]:
        with self._lock:
            row = self._booster.predict(self._dmatrix(x), pred_contribs=True, validate_features=True)[0]
        values = [float(v) for v in row]
        return values[-1], values[:-1]
