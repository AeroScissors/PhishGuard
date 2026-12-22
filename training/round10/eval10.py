"""Round 10 evaluation: scores the test part once with the frozen model and prints the release gate (README). Writes OUT/eval10.json."""
import json
import sys

import numpy as np
import pandas as pd
from common10 import FROZEN, OUT, SMOKE, V1, V1_HIGH, V1_MANIFEST, extract_features, final_scores, sha256, warns
from fit10 import rates

from phishguard_detection.providers.artifacts import load_model, read_manifest


def wilson(k, n, z=1.96):
    """95% range for k of n."""
    if not n:
        return None
    p, d = k / n, 1 + z * z / n
    c, h = (p + z * z / (2 * n)) / d, z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return [round(c - h, 4), round(c + h, 4)]


def share(mask):
    return {"n": int(mask.size), "warned": int(mask.sum()), "rate": float(mask.mean()) if mask.size else None, "range_95": wilson(int(mask.sum()), int(mask.size))}


out = OUT / "eval10.json"
if out.exists() and not SMOKE:
    sys.exit(f"ERROR: {out} exists; the test part is scored once.")
frozen = json.loads(FROZEN.read_text(encoding="utf-8"))
assert frozen["smoke"] == SMOKE and frozen["base_sha256"] == sha256(V1 / V1_MANIFEST["artifact_file"]), "the frozen model does not match this run"
everything = pd.read_parquet(OUT / "test.parquet")
df = everything[everything.part == "test"].reset_index(drop=True)
y, base, age, none = df.label.values, df.v1.values, df.age.values, np.full(len(df), np.nan)
new, old = warns(frozen, base, age), warns(frozen, base, none)
new_legit = everything[(everything.label == 0) & (everything.age <= 365)]
nl = warns(frozen, new_legit.v1.values, new_legit.age.values)

# (e): with no age, the scores are v1's, and v1's batch scores are what the server computes for the same links
engine = load_model(V1, read_manifest(V1))
sample = df.sample(min(500, len(df)), random_state=10)
server = np.array([float(engine.predict_proba(list(extract_features(u).vector))) for u in sample.url])
off_same = bool(np.array_equal(final_scores(frozen, base, none), base)) and float(np.abs(server - sample.v1.values).max()) <= 1e-6

r = {"smoke": SMOKE, "frozen_sha256": sha256(FROZEN), "test_sha256": sha256(OUT / "test.parquet"), "with_age": rates(y, new), "v1": rates(y, old),
     "recall_95": {"with_age": share(new[y == 1]), "v1": share(old[y == 1])}, "false_warnings_95": {"with_age": share(new[y == 0]), "v1": share(old[y == 0])},
     "blocked_by_v1": {"phishing": share(base[y == 1] >= V1_HIGH), "legitimate": share(base[y == 0] >= V1_HIGH)},
     "new_legit_within_365_days": share(nl), "new_legit_within_90_days": share(nl[new_legit.age.values <= 90]),
     "by_source": {s: {"with_age": share(new[df.source == s]), "v1": share(old[df.source == s])} for s in sorted(df.source.unique())},
     "by_ending": {t: {"phishing": share(new[(end == t) & (y == 1)]), "legitimate": share(new[(end == t) & (y == 0)])} for end in [df.domain.str.rsplit(".", n=1).str[-1].values] for t in pd.Series(end).value_counts().index[:15]},
     "no_age_found": {"phishing": float(np.isnan(age[y == 1]).mean()), "legitimate": float(np.isnan(age[y == 0]).mean())}, "server_max_difference": float(np.abs(server - sample.v1.values).max())}
a, b = r["with_age"], r["v1"]
r["gate"] = {"(a) test F1 is at least 0.92": a["f1"] >= 0.92,
             "(b) false-warning rate is at most v1's": a["false_warning_rate"] <= b["false_warning_rate"],
             "(c) recall is at least v1's": a["recall"] >= b["recall"],
             "(d) at most 5% of at least 300 legitimate sites under a year old are warned on": len(nl) >= (1 if SMOKE else 300) and nl.mean() <= 0.05,
             "(e) with domain age off, every score is v1's": off_same}
r["gate"] = {k: bool(v) for k, v in r["gate"].items()}
r["pass"] = all(r["gate"].values())
out.write_text(json.dumps(r, indent=1), encoding="utf-8")
for name in ("with_age", "v1"):
    print(f"{name:9s} F1={r[name]['f1']:.4f} recall={r[name]['recall']:.4f} false-warning rate={r[name]['false_warning_rate']:.4f}  {r[name]}")
print("new legitimate sites, within 365 days:", r["new_legit_within_365_days"], "| within 90 days:", r["new_legit_within_90_days"], "\nno age found:", r["no_age_found"])
print("RELEASE GATE:", "PASS" if r["pass"] else "FAIL (nothing ships)", "(SMOKE, not a result)" if SMOKE else "")
for k, ok in r["gate"].items():
    print("  ", "pass" if ok else "FAIL", k)
