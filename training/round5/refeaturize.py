"""Recompute the feature matrix with the installed extractor (schema 1.1.0) and check
that the first 35 columns are identical to the 1.0.0 matrix."""
import time, numpy as np, pandas as pd
from multiprocessing import Pool
from phishguard_detection import extract_features, FEATURE_NAMES, FEATURE_SCHEMA_VERSION
B = "/home/trainer/data/build/"
def feat(urls): return [extract_features(u).vector for u in urls]
if __name__ == "__main__":
    rows = pd.read_parquet(B + "rows.parquet"); old = np.load(B + "X.npy")
    u = rows.url.tolist(); chunks = [u[i:i + 5000] for i in range(0, len(u), 5000)]
    t = time.time()
    with Pool(4) as p: X = np.array([v for c in p.map(feat, chunks) for v in c], dtype=np.float64)
    print("schema", FEATURE_SCHEMA_VERSION, X.shape, round(time.time() - t), "s")
    same = np.array_equal(X[:, :35], old[:, :35]); print("first 35 identical to 1.0.0 matrix:", same)
    np.save(B + "X11.npy", X)
    assert same
