"""Round 6: builds detection/phishguard_detection/data/tld_abuse.json, the table behind
the tld_abuse_score feature (schema 1.2.0), then writes that column into build/X.npy.

Phishing side: distinct registrable domains of phishing rows in the TRAINING split only.
Popular side: distinct registrable domains of the Majestic Million, ranks 30,001 to
1,000,000 (ranks 1-30,000 are the majestic_top30k evaluation set), minus any domain
that is a training phishing domain. Counting domains, not URLs, keeps one site with many
URLs from deciding its TLD's score.

score(tld) = ln((p_eff + k/2) / (l_eff + k/2)), with p_eff = p * N / (2P) and
l_eff = l * N / (2L): class-balanced log-odds of the TLD, shrunk toward 0 by k pseudo
domains. TLDs with fewer than MIN_DOMAINS domains on both sides together get no entry (0).

usage: python make_tld_abuse_table.py OUT_JSON
"""
import csv
import json
import math
import sys
from collections import Counter
from pathlib import Path

import numpy as np

from common5 import ROOT, B, load
from phishguard_detection import FEATURE_NAMES
from phishguard_detection.features import _EXTRACTOR

K, MIN_DOMAINS = 50.0, 30
MAJESTIC = ROOT + "/data/day1/majestic_million.csv"
rows, X = load()
tr = np.load(B + "split.npz")["train"]
ip = X[:, FEATURE_NAMES.index("has_ip_host")] > 0
m = np.zeros(len(rows), bool)
m[tr] = True
phish = set(rows.registrable_domain.values[m & (rows.label.values == 1) & ~ip])
popular = set()
with open(MAJESTIC, encoding="utf-8-sig", newline="") as fh:
    for r in csv.DictReader(fh):
        if int(r["GlobalRank"]) <= 30000:
            continue
        e = _EXTRACTOR((r["Domain"] or "").strip().lower())
        if e.domain and e.suffix:
            popular.add(f"{e.domain}.{e.suffix}")
popular -= phish
tld = lambda d: d.rsplit(".", 1)[-1]  # noqa: E731  last label = the feature's tld for any registrable domain
pc, lc = Counter(map(tld, phish)), Counter(map(tld, popular))
P, L = len(phish), len(popular)
N = P + L
table = {}
for t in sorted(set(pc) | set(lc)):
    p, lo = pc[t], lc[t]
    if p + lo < MIN_DOMAINS or not (t.isalpha() or t.startswith("xn--")):
        continue
    table[t] = round(math.log((p * N / (2 * P) + K / 2) / (lo * N / (2 * L) + K / 2)), 3)
out = {
    "version": "1.2.0",
    "description": ("Smoothed log ratio of the share of known phishing domains to the share of popular (top-sites list) domains "
                    "that use this top-level domain; 0 for TLDs not listed and for IP hosts."),
    "method": (f"Distinct registrable domains: {P} phishing domains from the training split of the PhishGuard round-6 pool "
               f"(domain-grouped, seed 42) against {L} Majestic Million domains ranked 30,001 to 1,000,000. Class-balanced "
               f"log-odds with k={K:g} pseudo-domains shrinking toward 0; TLDs with at least {MIN_DOMAINS} domains. Built by "
               "training/round6/make_tld_abuse_table.py."),
    "provenance": ("Phishing: PhiUSIIL (CC BY 4.0), Phishing.Database inactive list (MIT), ealvaradob/phishing-dataset, "
                   "PhishTank snapshot 2026-12-16. Popular: Majestic Million by Majestic (CC BY 3.0), downloaded 2026-12-16."),
    "tlds": table,
}
json.dump(out, open(sys.argv[1], "w", encoding="utf-8"), indent=1)
show = ["com", "net", "org", "info", "biz", "io", "app", "dev", "co", "top", "xyz", "online", "shop", "cn", "ru", "de", "uk"]
print(P, L, len(table), {t: table.get(t) for t in show})

# write the column into X with the table just built (same rule as the feature: 0 for IP hosts and unlisted TLDs)
j = FEATURE_NAMES.index("tld_abuse_score")
hosts = rows.hostname.values
X[:, j] = [0.0 if ip[i] else table.get(tld(hosts[i].rstrip(".")), 0.0) for i in range(len(rows))]
matrix = Path(B) / "X.npy"
pending = matrix.with_name("X.pending.npy")
np.save(pending, X)
pending.replace(matrix)
print("tld_abuse_score written; non-zero rows:", int((X[:, j] != 0).sum()), "of", len(rows))
