"""Builds detection/phishguard_detection/data/tld_risk.json from the TRAIN split only.
Generic TLDs only (country-code TLDs stay neutral: their mix in these sources reflects
which countries the crawl and the phishing feeds cover, not real risk)."""
import json, sys, numpy as np, pandas as pd
from common5 import *
rows, _ = load(); s = np.load(B + "split.npz"); tr = s["train"]
r = rows.iloc[tr]
ip = r.hostname.str.fullmatch(r"[0-9.]+|\[.*\]")
tld = r.hostname.str.rsplit(".", n=1).str[-1]
d = pd.DataFrame({"tld": tld.values, "y": r.label.values, "w": weights(rows, tr)})[~ip.values]
prior = float((d.w * d.y).sum() / d.w.sum()); k = 50.0
g = d.groupby("tld").agg(n=("y", "size"), pw=("w", lambda x: 0.0))
pw = (d.w * d.y).groupby(d.tld).sum(); lw = (d.w * (1 - d.y)).groupby(d.tld).sum()
g["pw"], g["lw"] = pw, lw
g["logodds"] = np.log((g.pw + k * prior) / (g.lw + k * (1 - prior)))
g = g[(g.n >= 200) & (g.index.str.len() > 2) & g.index.str.fullmatch(r"[a-z]+")]
out = {"version": "1.1.0",
       "description": "Smoothed log-odds of phishing per generic top-level domain. 0 for any TLD not listed (all country-code TLDs, IP hosts, rare TLDs).",
       "method": f"Fit on the training split of the PhishGuard 1.1.0 training pool only (domain-grouped, seed 42), class- and URL-shape-balanced weights, additive smoothing k={k} toward the class prior, TLDs with >= 200 training URLs.",
       "provenance": "Phishing: PhiUSIIL (CC BY 4.0), Phishing.Database inactive list (MIT), ealvaradob/phishing-dataset. Legitimate: Common Crawl CC-MAIN-2026-25 URL index sample, PhiUSIIL legitimate. See review-5 dataset audit.",
       "tlds": {t: round(float(v), 3) for t, v in sorted(g.logodds.items())}}
json.dump(out, open(sys.argv[1], "w"), indent=1); print(len(out["tlds"]), sorted(out["tlds"].items(), key=lambda kv: -kv[1])[:10])
