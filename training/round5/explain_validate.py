"""Explainability check for the shipped XGBoost model (URL text only, nothing visited).
On a seeded sample of independent and diagnostic URLs it checks that:
 1. bias + TreeSHAP contributions equal the model's log-odds (additivity);
 2. every shown reason is a plain sentence: no internal feature name or
    underscore, ends with "raised/lowered the risk estimate.", direction word
    matches the sign of the contribution, no fallback "<name> is <v>" text;
 3. the top reason is faithful: replacing that feature's value with the median
    value of legitimate training URLs moves the score the way the reason says.
Run with the training environment's Python, -I."""
import json, math, random, sys
from collections import Counter
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, "/home/trainer/phishguard/detection")
from phishguard_detection import FEATURE_NAMES, extract_features
from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider
prov = SklearnDetectionProvider.from_directory(Path("/home/trainer/phishguard/models/xgb-multisource-v1"))
eng = prov._engine
rows = pd.read_parquet("/home/trainer/data/build/rows.parquet")
X = np.load("/home/trainer/data/build/X.npy", mmap_mode="r")
split = np.load("/home/trainer/data/build/split.npz")
train = split["train"]
legit_train = train[rows["label"].to_numpy()[train] == 0]
median = np.median(np.asarray(X[np.sort(np.random.default_rng(0).choice(legit_train, 50000, replace=False))]), axis=0)
sample = pd.concat([rows[rows.role == "independent"].sample(1500, random_state=42), rows[rows.role == "diagnostic"]])
add_err, n_reasons, bad, fallback, faithful, unfaithful, top_feats = 0.0, 0, [], 0, 0, 0, Counter()
for r in sample.itertuples():
    v = extract_features(r.served_url).vector
    p = eng.predict_proba(v)
    bias, contrib = eng.model.contributions(v)
    add_err = max(add_err, abs(bias + sum(contrib) - math.log(p / (1 - p))))
    reasons = prov._explain(v)
    for e in reasons:
        n_reasons += 1
        t = e["explanation"]
        if "_" in t or e["feature"] in t or not t.endswith(("raised the risk estimate.", "lowered the risk estimate.")) or (("raised" in t) != (e["contribution"] > 0)):
            bad.append(t)
        if t.split(",")[0].endswith(f" is {e['value']:g}"):
            fallback += 1
    if reasons:
        top = reasons[0]; i = FEATURE_NAMES.index(top["feature"]); top_feats[top["feature"]] += 1
        if v[i] != median[i]:
            w = list(v); w[i] = float(median[i])
            moved = p - eng.predict_proba(w)  # positive: feature raised the score
            if moved == 0: continue
            if (moved > 0) == (top["contribution"] > 0): faithful += 1
            else: unfaithful += 1
out = {"urls": len(sample), "reasons_checked": n_reasons, "max_additivity_error_log_odds": add_err,
       "reasons_failing_plain_sentence_checks": len(bad), "examples_failing": bad[:5], "fallback_sentences": fallback,
       "top_reason_direction_agrees_with_median_swap": faithful, "top_reason_direction_disagrees": unfaithful,
       "most_common_top_reasons": top_feats.most_common(10)}
examples = []
for u in ["http://secure-login-verify.account-update.test/wp-admin/signin.php?user=a@b.test", "https://docs.python.org/3/library/json.html", "https://docs.google.com/document/d/1AbCdEfGhIjKlMnOp/edit"]:
    v = extract_features(u).vector
    examples.append({"url": u, "probability": round(eng.predict_proba(v), 4), "reasons": [e["explanation"] for e in prov._explain(v)]})
out["examples"] = examples
print(json.dumps(out, indent=1))
