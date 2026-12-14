"""Experiment batch 2 of candidate features."""
import re, numpy as np
from urllib.parse import urlsplit, unquote
from multiprocessing import Pool
from common5 import *
from phishguard_detection.features import SUSPICIOUS_KEYWORDS
NAMES2 = ["keyword_in_host", "keyword_in_path", "keyword_in_query", "path_random_token", "query_base64_like", "query_has_email",
          "host_numeric_label", "path_ends_slash", "filename_length", "path_upper_count", "host_brandless_keyword_hyphen"]
B64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
EMAIL = re.compile(r"[\w.+-]+(@|%40)[\w-]+\.[\w.]+")
def rnd(t):
    return len(t) >= 12 and sum(c.isdigit() for c in t) >= 2 and sum(c.isalpha() for c in t) >= 4
def f(url):
    s = urlsplit(url); h = s.hostname or ""; path = s.path or "/"; q = s.query
    lp, lq = unquote(path).lower(), unquote(q).lower()
    toks = [t for t in re.split(r"[/\-_.=&?]+", path) if t]
    return [sum(k in h for k in SUSPICIOUS_KEYWORDS), sum(k in lp for k in SUSPICIOUS_KEYWORDS), sum(k in lq for k in SUSPICIOUS_KEYWORDS),
            any(rnd(t) for t in toks), bool(B64.search(q)), bool(EMAIL.search(unquote(q))),
            any(l.isdigit() for l in h.split(".")[:-1]), path.endswith("/"), len(path.rsplit("/", 1)[-1]), sum(c.isupper() for c in path),
            ("-" in h) and any(k in h for k in SUSPICIOUS_KEYWORDS)]
if __name__ == "__main__":
    rows, X = load()
    with Pool(4) as pool: E = np.array(pool.map(f, rows.url.values, chunksize=5000), dtype=np.float64)
    np.save(B + "X_extra2.npy", E); print(E.shape)
