import json, numpy as np, pandas as pd
from common5 import *
rows, X = load()
tr, va, te = make_split(rows)
np.savez("/home/trainer/data/build/split.npz", train=tr, val=va, test=te)
rows["split"] = rows.role
for n, i in (("train", tr), ("val", va), ("test", te)): rows.loc[i, "split"] = n
a = {}
a["split_counts"] = rows.groupby(["split", "source", "label", "shape"]).size().rename("rows").reset_index().to_dict("records")
sets = {n: set(rows.registrable_domain.values[i]) for n, i in (("train", tr), ("val", va), ("test", te))}
ind = set(rows.registrable_domain[rows.role == "independent"])
a["domain_overlap"] = {"train_val": len(sets["train"] & sets["val"]), "train_test": len(sets["train"] & sets["test"]),
                       "val_test": len(sets["val"] & sets["test"]), "pool_independent": len((sets["train"] | sets["val"] | sets["test"]) & ind)}
pool = rows[rows.role == "pool"]
mixed = pool.groupby("registrable_domain").label.nunique()
a["pool_domains_with_both_labels"] = int((mixed > 1).sum())
a["pool_domains"] = int(len(mixed))
# shortcut audit: per source/label summary of selected features
F = list(FEATURE_NAMES)
df = pd.DataFrame(X, columns=F); df["source"] = rows.source; df["label"] = rows.label; df["role"] = rows.role
cols = ["uses_https", "subdomain_count", "hostname_entropy", "hostname_length", "url_length", "path_depth", "query_param_count", "tld_is_high_abuse", "suspicious_keyword_count", "has_ip_host", "brand_in_path", "is_trusted_brand_domain"]
g = df.groupby(["role", "source", "label"])[cols].mean().round(3)
a["feature_means_by_source_label"] = g.reset_index().to_dict("records")
www = rows.hostname.str.startswith("www.")
a["www_share_by_source_label"] = www.groupby([rows.role, rows.source, rows.label]).mean().round(3).reset_index().rename(columns={"hostname": "www_share"}).to_dict("records")
json.dump(a, open("/home/trainer/data/build/split_audit.json", "w"), indent=1, default=str)
print(json.dumps(a["domain_overlap"]), a["pool_domains_with_both_labels"], a["pool_domains"])
print(g.to_string())
print(pd.DataFrame(a["www_share_by_source_label"]).to_string())
