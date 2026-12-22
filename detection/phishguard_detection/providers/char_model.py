"""The character model of a stacked model (``xgboost_char_stack``).

A small convolutional network reads the link's text character by character and
gives one score from 0 to 1; that score is one more input to an XGBoost model,
next to the 63 feature-schema values, so explanations keep working through
TreeSHAP. The network is trained with PyTorch (training/round8) and stored as
plain arrays in JSON; serving runs the forward pass here with numpy only.

The text it reads (``char_text``) is the host without its public suffix and
without a leading ``www.``, then the path and query. The suffix is left out so the
network cannot learn a label prior per ending, which is the problem round 7
removed from the TLD score; scheme, port and the ``www.`` prefix are already
features of their own.

Layout (PyTorch conventions, float32 little-endian, base64):
``embedding`` (vocabulary + 2, dim), row 0 is padding and row 1 any other
character; ``convs``: Conv1d weights (filters, dim, width) over the whole padded
text, each followed by ReLU and a max over positions; the pooled values are
concatenated and go through ``dense`` Linear layers (out, in), with ReLU between
them; the last has one output, a logit.

A bundle (one JSON file, one hash) holds the character model, its own check
samples and the XGBoost model:
``{"phishguard_format": "xgboost_char_stack", "format_version": 1,
"char_feature": "char_model_score", "char_model": {...}, "xgboost": {...}}``.
Version 2 holds ``"char_models": [...]``, 1 to 5 character models; its score is
the sigmoid of their averaged logits (an ensemble of seeds, round 9).
"""

from __future__ import annotations

import base64
import json
import math
import string

import numpy as np

FORMAT = "xgboost_char_stack"
FORMAT_VERSION = 1  # one character model
ENSEMBLE_VERSION = 2  # several, averaged
MAX_MODELS = 5
CHAR_FEATURE = "char_model_score"
ARCHITECTURE = "char_cnn_v1"
VOCAB = string.printable[:95]  # printable ASCII except the whitespace controls
MAX_LEN = 200
MAX_PARAMETERS = 5_000_000
MAX_LAYERS = 8
SAMPLE_TOLERANCE = 1e-4
_BATCH = 256


class CharModelError(ValueError):
    pass


def char_text(host: str, host_type: str, public_suffix: str, path: str, query: str) -> str:
    if host_type == "domain" and public_suffix and host.endswith("." + public_suffix):
        host = host[: -len(public_suffix) - 1]
    if host.startswith("www."):
        host = host[4:]
    return (host + (path or "/") + ("?" + query if query else ""))[:MAX_LEN]


def text_for(features) -> str:
    """The character model's text for a FeatureSet from ``extract_features``."""
    p, md = features.parsed, features.metadata
    return char_text(p.host, p.host_type, md.get("public_suffix") or "", p.path, p.query)


def encode(texts, vocab: str = VOCAB, max_len: int = MAX_LEN) -> np.ndarray:
    """Character ids, padded with 0 to ``max_len``; 1 is any character outside the vocabulary."""
    table = {c: i + 2 for i, c in enumerate(vocab)}
    out = np.zeros((len(texts), max_len), dtype=np.int64)
    for row, text in enumerate(texts):
        ids = [table.get(c, 1) for c in text[:max_len]]
        out[row, : len(ids)] = ids
    return out


def encode_array(a) -> dict:
    a = np.ascontiguousarray(a, dtype="<f4")
    return {"shape": list(a.shape), "data": base64.b64encode(a.tobytes()).decode("ascii")}


def _decode_array(raw, shape_check: int) -> np.ndarray:
    if not isinstance(raw, dict) or not isinstance(raw.get("shape"), list) or not isinstance(raw.get("data"), str):
        raise CharModelError("arrays must be {shape, data}")
    shape = raw["shape"]
    if len(shape) != shape_check or not all(isinstance(n, int) and n > 0 for n in shape):
        raise CharModelError(f"array must have {shape_check} positive dimensions, got {shape}")
    try:
        data = base64.b64decode(raw["data"], validate=True)
    except ValueError as exc:
        raise CharModelError("array data is not base64") from exc
    if len(data) != 4 * math.prod(shape):
        raise CharModelError(f"array data does not match its shape {shape}")
    a = np.frombuffer(data, dtype="<f4").reshape(shape).astype(np.float32)
    if not np.isfinite(a).all():
        raise CharModelError("array has non-finite values")
    return a


class CharCNN:
    def __init__(self, raw: dict, *, check_samples: bool = True) -> None:
        # check_samples=False only while an exporter computes the samples it will store
        if not isinstance(raw, dict) or raw.get("architecture") != ARCHITECTURE:
            raise CharModelError(f"character model architecture must be {ARCHITECTURE}")
        self.vocab = raw.get("vocab")
        self.max_len = raw.get("max_len")
        if not isinstance(self.vocab, str) or not 1 <= len(self.vocab) <= 1000 or len(set(self.vocab)) != len(self.vocab):
            raise CharModelError("vocab must be a string of distinct characters")
        if not isinstance(self.max_len, int) or not 8 <= self.max_len <= 1024:
            raise CharModelError("max_len must be 8 to 1024")
        self.embedding = _decode_array(raw.get("embedding"), 2)
        if self.embedding.shape[0] != len(self.vocab) + 2:
            raise CharModelError("embedding needs one row per vocabulary character plus padding and other")
        dim = self.embedding.shape[1]
        convs, dense = raw.get("convs"), raw.get("dense")
        if not isinstance(convs, list) or not isinstance(dense, list) or not 1 <= len(convs) <= MAX_LAYERS or not 1 <= len(dense) <= MAX_LAYERS:
            raise CharModelError(f"convs and dense must be lists of 1 to {MAX_LAYERS} layers")
        self.convs = []
        for layer in convs:
            w, b = _decode_array((layer or {}).get("weight"), 3), _decode_array((layer or {}).get("bias"), 1)
            if w.shape[1] != dim or b.shape[0] != w.shape[0] or w.shape[2] > self.max_len:
                raise CharModelError("conv layer shapes do not fit")
            self.convs.append((w, b))
        width = sum(w.shape[0] for w, _ in self.convs)
        self.dense = []
        for layer in dense:
            w, b = _decode_array((layer or {}).get("weight"), 2), _decode_array((layer or {}).get("bias"), 1)
            if w.shape[1] != width or b.shape[0] != w.shape[0]:
                raise CharModelError("dense layer shapes do not fit")
            self.dense.append((w, b))
            width = w.shape[0]
        if width != 1:
            raise CharModelError("the last dense layer must have one output")
        n = self.embedding.size + sum(w.size + b.size for w, b in self.convs + self.dense)
        if n > MAX_PARAMETERS:
            raise CharModelError(f"character model has {n} parameters, more than {MAX_PARAMETERS}")
        self.sample_difference = None
        if check_samples:
            self._check_samples(raw.get("samples"))

    def _check_samples(self, samples) -> None:
        if not isinstance(samples, list) or not 1 <= len(samples) <= 200:
            raise CharModelError("character model needs 1 to 200 samples")
        for s in samples:
            if not isinstance(s, dict) or not isinstance(s.get("text"), str) or not isinstance(s.get("score"), (int, float)):
                raise CharModelError("samples must be {text, score}")
        got = self.scores([s["text"] for s in samples])
        worst = float(np.max(np.abs(got - np.array([s["score"] for s in samples]))))
        if worst > SAMPLE_TOLERANCE:
            raise CharModelError(f"character model does not reproduce its samples (largest difference {worst:.2e})")
        self.sample_difference = worst

    def logits(self, ids: np.ndarray) -> np.ndarray:
        out = []
        for start in range(0, len(ids), _BATCH):
            x = self.embedding[ids[start : start + _BATCH]]  # (n, L, dim)
            pooled = []
            for w, b in self.convs:
                win = np.lib.stride_tricks.sliding_window_view(x, w.shape[2], axis=1)  # (n, L-k+1, dim, k)
                pooled.append(np.maximum(np.tensordot(win, w, axes=([2, 3], [1, 2])) + b, 0).max(axis=1))
            h = np.concatenate(pooled, axis=1)
            for i, (w, b) in enumerate(self.dense):
                h = h @ w.T + b
                if i < len(self.dense) - 1:
                    h = np.maximum(h, 0)
            out.append(h[:, 0])
        return np.concatenate(out).astype(np.float64) if out else np.zeros(0)

    def text_logits(self, texts) -> np.ndarray:
        return self.logits(encode(texts, self.vocab, self.max_len))

    def scores(self, texts) -> np.ndarray:
        return _sigmoid(self.text_logits(texts))

    def score(self, text: str) -> float:
        return float(self.scores([text])[0])


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(z, -60, 60)))


class CharEnsemble:
    """Several character models; the score is the sigmoid of their averaged logits."""

    def __init__(self, raws, *, check_samples: bool = True) -> None:
        if not isinstance(raws, list) or not 1 <= len(raws) <= MAX_MODELS:
            raise CharModelError(f"char_models must be a list of 1 to {MAX_MODELS} character models")
        self.models = [CharCNN(r, check_samples=check_samples) for r in raws]

    def scores(self, texts) -> np.ndarray:
        return _sigmoid(np.mean([m.text_logits(texts) for m in self.models], axis=0))

    def score(self, text: str) -> float:
        return float(self.scores([text])[0])


def write_bundle(xgboost_json: bytes, char_model: dict | list) -> bytes:
    """One stacked-model file from an XGBoost JSON model and a character model dict (version 1) or a list of them (version 2)."""
    ensemble = isinstance(char_model, list)
    CharEnsemble(char_model) if ensemble else CharCNN(char_model)  # refuse to write a model that would not load
    return json.dumps({"phishguard_format": FORMAT, "format_version": ENSEMBLE_VERSION if ensemble else FORMAT_VERSION,
                       "char_feature": CHAR_FEATURE, ("char_models" if ensemble else "char_model"): char_model,
                       "xgboost": json.loads(xgboost_json)}).encode("utf-8")


def read_bundle(raw: dict) -> tuple[bytes, CharCNN | CharEnsemble]:
    """Checks a parsed bundle; returns the XGBoost part as JSON bytes and the loaded character model or ensemble."""
    version = raw.get("format_version") if isinstance(raw, dict) else None
    if not isinstance(raw, dict) or raw.get("phishguard_format") != FORMAT or version not in (FORMAT_VERSION, ENSEMBLE_VERSION):
        raise CharModelError(f"not a {FORMAT} version {FORMAT_VERSION} or {ENSEMBLE_VERSION} file")
    if raw.get("char_feature") != CHAR_FEATURE:
        raise CharModelError(f"char_feature must be {CHAR_FEATURE}")
    cnn = CharEnsemble(raw.get("char_models")) if version == ENSEMBLE_VERSION else CharCNN(raw.get("char_model"))
    return json.dumps(raw.get("xgboost")).encode("utf-8"), cnn
