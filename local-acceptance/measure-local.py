"""Modest local-only acceptance/latency probe; credentials stay outside Git."""
import concurrent.futures
import json
import os
from pathlib import Path
import ssl
import statistics
import tempfile
import time

import httpx
from phishguard_detection import extract_features
from phishguard_detection.providers.artifacts import load_model, read_manifest

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "local-acceptance/test-results"
ctx = ssl.create_default_context(cafile=str(Path(tempfile.gettempdir()) / "phishguard-local-tls.crt"))
c = httpx.Client(base_url="https://localhost", verify=ctx, trust_env=False, timeout=20)
password = (Path(tempfile.gettempdir()) / "phishguard-qa-admin-password.local").read_text()
r = c.post("/api/v1/auth/login", json={"email": "local-qa@phishguard.test", "password": password})
r.raise_for_status()
csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
code = c.post("/api/v1/enrollment-codes", headers=csrf,
              json={"label": "Local controlled performance probe", "max_uses": 1}).json()["code"]
device = c.post("/api/v1/enroll", json={"enrollment_code": code, "device_name": "Local performance probe"}).json()
auth = {"Authorization": "Bearer " + device["api_key"]}
stamp = time.time_ns()


def summary(values):
    ordered = sorted(values)
    return {"n": len(values), "median_ms": round(statistics.median(values), 3),
            "p95_ms": round(ordered[min(len(ordered)-1, int(len(ordered)*0.95))], 3),
            "max_ms": round(max(values), 3)}


def check(url):
    start = time.perf_counter()
    res = c.post("/api/v1/check", headers=auth, json={"url": url, "trigger": "manual"})
    res.raise_for_status()
    return (time.perf_counter()-start)*1000, res.json()


results = {"scope": "Windows host + local Docker HTTPS gateway; synthetic reserved URLs only", "concurrency": 4}
samples = [check(f"https://latency-{stamp}-{i}.example.test/docs?a={i}") for i in range(20)]
results["api_uncached_serial"] = summary([s[0] for s in samples])
cached_url = f"https://cache-{stamp}.example.test/docs?a=1"
check(cached_url)
cached = [check(cached_url) for _ in range(20)]
results["api_cached_serial"] = {**summary([s[0] for s in cached]),
                                "cache_hits": sum(bool(s[1]["cache"]["hit"]) for s in cached)}
start = time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    concurrent_samples = list(pool.map(check, [f"https://load-{stamp}-{i}.example.test/docs?a={i}" for i in range(40)]))
elapsed = time.perf_counter()-start
results["api_concurrent"] = {**summary([s[0] for s in concurrent_samples]),
                             "elapsed_seconds": round(elapsed, 3), "requests_per_second": round(40/elapsed, 2)}
detail = c.get("/api/v1/verdicts/" + samples[0][1]["verdict_id"]).json()
results["model_live"] = {"enforcement_mode": detail.get("enforcement_mode"),
                         "stored_feature_count": len(detail.get("features") or {}),
                         "shadow": detail.get("shadow")}
# Keep only synthetic per-feature explanations; no secrets or request headers.
feedback = c.post("/api/v1/feedback", headers=auth,
                  json={"verdict_id": samples[0][1]["verdict_id"], "kind": "false_positive", "comment": "Controlled QA label"})
feedback.raise_for_status()
results["feedback_pending"] = feedback.json()["status"]
results["feedback_id"] = feedback.json()["feedback_id"]
results["verdict_id"] = samples[0][1]["verdict_id"]
results["unauthenticated_admin_status"] = httpx.get("https://localhost/api/v1/devices", verify=ctx).status_code
results["missing_csrf_status"] = c.post("/api/v1/enrollment-codes", json={"label": "must reject"}).status_code
results["cors_allow_origin"] = c.options("/api/v1/check", headers={"Origin": "https://untrusted.example", "Access-Control-Request-Method": "POST"}).headers.get("access-control-allow-origin")
results["https_headers"] = {k: v for k, v in c.get("/").headers.items() if k in
                           ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy")}
model_dir = ROOT / "models/xgb-multisource-v1"
engine = load_model(model_dir, read_manifest(model_dir))
vector = extract_features("https://example.test/docs?chapter=2").vector
for label, fn in [("feature_extraction", lambda: extract_features("https://example.test/docs?chapter=2")),
                  ("model_inference", lambda: engine.predict_proba(vector)),
                  ("tree_shap", lambda: engine.contributions(vector))]:
    fn()
    times = []
    for _ in range(50):
        start = time.perf_counter()
        fn()
        times.append((time.perf_counter()-start)*1000)
    results[label] = summary(times)
results["model_explanation_method"] = engine.explanation_method
results["host_omp_num_threads"] = os.environ.get("OMP_NUM_THREADS")
(OUT / "performance.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
print(json.dumps({k: v for k, v in results.items() if k not in ("model_live", "https_headers")}, indent=2))
