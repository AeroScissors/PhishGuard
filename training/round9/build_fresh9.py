"""Round 9 fresh check sets (gate (e)), built after the dataset. Both exclude every registrable domain that appears anywhere in rows.parquet.
- legitimate: Majestic ranks 30,001 to 60,000 as https home pages, built the way build_dataset.py builds majestic_top30k (same regex,
  serving form and featurisation), from the frozen data/day1/majestic_million.csv;
- phishing: PhishTank's verified online list downloaded by fetch9.py (source name phishtank_today), parsed as build_dataset.py parses the Day 1
  snapshot: http/https links, deduplicated, domain exclusion (rows.parquet includes the Day 1 PhishTank rows), then a fixed-seed sample of at
  most 50,000. Fewer than 200 links left stops a full run before any training (a smoke run warns). Text only; no address is ever opened.
Writes work/fresh.parquet, work/fresh_X.npy (the 63 features) and work/fresh_audit.json. PG_SMOKE=1 samples 2,000 of each.

usage: python build_fresh9.py
"""
import csv
import gzip
import json
import os
import re
import sys
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd
from common9 import B, FRESH, ROOT, SOURCE, W

from phishguard_detection import extract_features
from phishguard_detection.features import _registrable
from phishguard_detection.providers.char_model import text_for
from phishguard_detection.url_parsing import parse_url
from phishguard_ti.providers import PhishTankProvider

sys.path.insert(0, ROOT + "/ml_training_kit/scripts")
from _common import serving_form  # noqa: E402

SMOKE = os.environ.get("PG_SMOKE") == "1"
CAP, SEED, MIN_PHISHING = (2000 if SMOKE else 50_000), 9, 200  # the plan's minimum (second amendment)
SCHEME = re.compile(r"^(https?)://", re.I)


def served_domain(line):
    """(serving form, registrable domain) of one list line, or None if it is not a parsable http(s) link."""
    if not SCHEME.match(line):
        return None
    served = serving_form(line)
    try:
        return served, _registrable(parse_url(served))[3]
    except Exception:  # noqa: BLE001 - unparsable list lines are dropped
        return None


def featurise(url):
    fs = extract_features(url)
    md, pr = fs.metadata, fs.parsed
    return fs.vector, md["registrable_domain"], md["hostname"], "home" if (pr.path in ("", "/") and not pr.query) else "deep", text_for(fs)


def main():
    out = Path(W + "fresh.parquet")
    if out.exists() and Path(W + "fresh_X.npy").exists() and Path(W + "fresh_audit.json").exists():
        print("fresh sets already built")
        return
    known = set(pd.read_parquet(B + "rows.parquet", columns=["registrable_domain"]).registrable_domain)
    rng = np.random.default_rng(SEED)
    audit = {"smoke": SMOKE, "dataset_registrable_domains": len(known), "download": json.loads((FRESH / "download.json").read_text(encoding="utf-8"))}
    with Pool(min(int(os.environ.get("PG_WORKERS", "4")), os.cpu_count() or 1)) as pool:
        # legitimate: Majestic ranks 30,001 to 60,000
        hosts = []
        with open(ROOT + "/data/day1/majestic_million.csv", encoding="utf-8-sig", newline="") as fh:
            for r in csv.DictReader(fh):
                rank = int(r["GlobalRank"])
                host = (r["Domain"] or "").strip().lower()
                if 30000 < rank <= 60000 and re.fullmatch(r"[a-z0-9.-]+", host) and "." in host:
                    hosts.append(f"https://{host}/")
        sd = pool.map(served_domain, hosts, chunksize=500)
        legit = list(dict.fromkeys(s for s, d in filter(None, sd) if d not in known))
        audit["legit"] = {"majestic_rank_30001_to_60000_home_pages": len(hosts), "parsable": sum(x is not None for x in sd), "after_domain_exclusion_and_dedupe": len(legit)}
        if len(legit) > CAP:
            legit = [legit[i] for i in sorted(rng.choice(len(legit), CAP, replace=False))]
        audit["legit"]["used"] = len(legit)
        # phishing: PhishTank's verified online list, parsed as build_dataset.py parses the Day 1 snapshot
        listed = PhishTankProvider().parse(gzip.decompress((FRESH / "phishtank-online-valid.csv.gz").read_bytes())).urls
        http = [x for x in listed if SCHEME.match(x) and len(x) < 2048]
        uniq = list(dict.fromkeys(http))
        sd = pool.map(served_domain, uniq, chunksize=2000)
        parsed = list(dict.fromkeys(s for s, d in filter(None, sd) if d not in known))
        audit["phishing"] = {"source": SOURCE, "listed_verified_online": len(listed), "http_https": len(http), "unique": len(uniq), "parsable": sum(x is not None for x in sd),
                             "excluded_by_domain": sum(1 for x in sd if x is not None and x[1] in known), "kept_after_exclusion_and_dedupe": len(parsed)}
        print(json.dumps(audit["phishing"]), flush=True)
        if len(parsed) < MIN_PHISHING:
            msg = (f"only {len(parsed)} PhishTank links are on registrable domains outside the dataset (check (e) needs at least {MIN_PHISHING}); "
                   "run again when PhishTank has listed more new sites")
            if not SMOKE:
                sys.exit(f"ERROR: {msg}. Stopped before any training.")
            print(f"WARNING (smoke only): {msg}", flush=True)
        assert parsed, "no fresh phishing link is left after the domain exclusion"
        if len(parsed) > CAP:
            parsed = [parsed[i] for i in sorted(rng.choice(len(parsed), CAP, replace=False))]
        audit["phishing"]["sampled"] = len(parsed)
        urls = legit + parsed
        res = pool.map(featurise, urls, chunksize=500)
    fresh = pd.DataFrame({"served_url": urls, "label": [0] * len(legit) + [1] * len(parsed), "set": ["fresh_majestic_30001_60000"] * len(legit) + [SOURCE] * len(parsed),
                          "registrable_domain": [r[1] for r in res], "hostname": [r[2] for r in res], "shape": [r[3] for r in res], "char_text": [r[4] for r in res]})
    audit["distinct_registrable_domains"] = {"legit": int(fresh.registrable_domain[fresh.label == 0].nunique()), "phishing": int(fresh.registrable_domain[fresh.label == 1].nunique())}
    audit["domains_in_both_fresh_sets"] = len(set(fresh.registrable_domain[fresh.label == 0]) & set(fresh.registrable_domain[fresh.label == 1]))
    assert not set(fresh.registrable_domain) & known, "a fresh row is on a registrable domain of the dataset"
    np.save(W + "fresh_X.npy", np.array([r[0] for r in res]))
    Path(W + "fresh_audit.json").write_text(json.dumps(audit, indent=1), encoding="utf-8")
    fresh.to_parquet(out)  # written last: its presence says the build finished
    print(json.dumps(audit, indent=1))


if __name__ == "__main__":
    main()
