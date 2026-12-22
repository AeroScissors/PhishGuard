"""Round 6 dataset build (round 5 plus the Day 1 PhishTank snapshot in the pool and the
Majestic top 30,000 home pages as an independent legitimate set): load every source as URL text, verify labels, put
URLs in the extension's serving form, featurise with the server's own code,
dedupe, drop conflicting labels, enforce domain caps, reserve independent sets
and write one parquet with provenance per row. Nothing is fetched from any URL.
"""
import json, os, re, sys, random, hashlib, collections, time
from pathlib import Path
import numpy as np, pandas as pd

ROOT = Path(__file__).resolve().parents[2].as_posix()  # the repository, wherever it is checked out

sys.path.insert(0, ROOT + "/ml_training_kit/scripts")
from _common import serving_form  # the kit's copy of the extension's form
from phishguard_detection.features import _EXTRACTOR
from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features

DAY1 = Path(ROOT + "/data/day1")
# sources are always round 6's; PG_ROUND=round7 writes the rebuilt dataset to data/round7/build
RAW = Path(ROOT + "/data/round6/raw"); OUT = Path(ROOT + "/data/" + os.environ.get("PG_ROUND", "round6") + "/build"); OUT.mkdir(parents=True, exist_ok=True)
SCHEME = re.compile(r"^(https?)://", re.I)
# round 8 only (both off by default, so rounds 6 and 7 build exactly as before): PG_CHAR_TEXT=1 adds the character
# model's text per row; PG_SMOKE_ROWS=N keeps N random rows per source, role and label for a quick test run
CHAR_TEXT = os.environ.get("PG_CHAR_TEXT") == "1"
SMOKE_ROWS = int(os.environ.get("PG_SMOKE_ROWS", "0"))
if CHAR_TEXT:
    from phishguard_detection.providers.char_model import text_for
rng = random.Random(20261213)
audit = {"schema": FEATURE_SCHEMA_VERSION, "sources": {}, "steps": []}

LICENSES = {
    "phiusiil": "UCI ML Repository dataset 967, Prasad & Chandra 2024, CC BY 4.0 (read from the it4lia/PhiUSIIL_cleaned mirror on Hugging Face, CC BY 4.0)",
    "phdb_inactive": "Phishing.Database phishing-links-INACTIVE.txt (GitHub, MIT)",
    "phdb_active": "Phishing.Database phishing-links-ACTIVE.txt (GitHub, MIT)",
    "ealvaradob": "ealvaradob/phishing-dataset urls.json (Hugging Face, Apache-2.0; compiled from a Kaggle URL dataset)",
    "cc_home": "Common Crawl CC-MAIN-2026-25 URL index, home pages only, via open-index/ccrawl-urls (Hugging Face, ODC-By 1.0)",
    "cc": "Common Crawl CC-MAIN-2026-25 URL index via open-index/ccrawl-urls (Hugging Face, ODC-By 1.0)",
    "pirocheto": "Hannousse & Yahiouche 2021 via pirocheto/phishing-url (Hugging Face, CC BY 4.0)",
    "destroylist": "PhishDestroy destroylist dns/content_active.json (Hugging Face mirror of GitHub list, MIT)",
    "github_curated": "links in public-apis, free-programming-books, sindresorhus/awesome, cs-video-courses READMEs (GitHub)",
    "phishtank": "PhishTank verified online database, snapshot 2026-12-16 18:25 UTC (training/day1/README.md has the SHA-256); PhishTank terms",
    "majestic_top30k": "Majestic Million by Majestic, ranks 1-30,000 as https home pages, CC BY 3.0; evaluation only",
    "curated_hard": "hand-written list of real services' URL formats with made-up IDs (round 5), diagnostic only",
}

def add(rows, url, label, source, role, extra=None):
    rows.append({"raw": url, "label": int(label), "source": source, "role": role, **(extra or {})})

def feat(chunk):
    out = []
    for r in chunk:
        raw = r["raw"].strip()
        mm = SCHEME.match(raw)
        if not mm:
            out.append(None if raw else None); continue
        url = serving_form(raw)
        try:
            fs = extract_features(url)
        except Exception:
            out.append(None); continue
        md = fs.metadata; pr = fs.parsed
        shape = "home" if (pr.path in ("", "/") and not pr.query) else "deep"
        out.append((pr.normalized, url, md["registrable_domain"], md["hostname"], shape, bool(pr.query), pr.scheme, fs.vector,
                    text_for(fs) if CHAR_TEXT else None))
    return out


def main():
    rows = []
    # --- PhiUSIIL (label_str is explicit; checked: legitimate rows are e.g. uni-mainz.de)
    m = pd.read_parquet(RAW / "hf/phiusiil_meta.parquet")
    m = m[m._keep_row]
    # Legitimate PhiUSIIL rows are all built as https://www.<domain> home pages, so
    # only a sample of 40,000 is kept; real home pages come from Common Crawl.
    leg = m[m.label_str == "legitimate"].sample(40000, random_state=5)
    m = pd.concat([m[m.label_str == "phishing"], leg])
    for u, l in zip(m.phiusiil_url, m.label_str):
        add(rows, u, 1 if l == "phishing" else 0, "phiusiil", "pool")
    audit["sources"]["phiusiil"] = {"rows": int(len(m)), "labels": m.label_str.value_counts().to_dict()}
    # --- Phishing.Database
    for fn, src, role in [("phishing-links-INACTIVE.txt", "phdb_inactive", "pool"), ("phishing-links-ACTIVE.txt", "phdb_active", "independent")]:
        n = 0
        for line in open(RAW / "phdb" / fn, encoding="utf-8", errors="replace"):
            u = line.strip()
            if u and not u.startswith("#"):
                add(rows, u, 1, src, role); n += 1
        audit["sources"][src] = {"rows": n, "labels": {"1": n}}
    # --- ealvaradob (label 1 phishing / 0 benign per card)
    e = json.load(open(RAW / "hf/ealvaradob_urls.json"))
    c = collections.Counter(x["label"] for x in e)
    for x in e:
        add(rows, x["text"], x["label"], "ealvaradob", "pool")
    audit["sources"]["ealvaradob"] = {"rows": len(e), "labels": {str(k): v for k, v in c.items()}}
    # --- pirocheto (status column)
    p = pd.concat([pd.read_parquet(RAW / "hf/pirocheto_train.parquet"), pd.read_parquet(RAW / "hf/pirocheto_test.parquet")])
    for u, s in zip(p.url, p.status):
        add(rows, u, 1 if s == "phishing" else 0, "pirocheto", "independent")  # audit only: overlaps the pool almost entirely
    audit["sources"]["pirocheto"] = {"rows": int(len(p)), "labels": p.status.value_counts().to_dict()}
    # --- PhishTank (Day 1 snapshot, verified online entries), training pool
    import gzip, csv
    from phishguard_ti.providers import PhishTankProvider
    pt = PhishTankProvider().parse(gzip.decompress((DAY1 / "phishtank.csv.gz").read_bytes()))
    for u in pt.urls:
        add(rows, u, 1, "phishtank", "pool")
    audit["sources"]["phishtank"] = {"rows": len(pt.urls), "provider_skipped": pt.skipped, "labels": {"1": len(pt.urls)}}
    # --- Majestic Million ranks 1-30,000 as home pages, independent legitimate set (popular sites)
    n = 0
    with open(DAY1 / "majestic_million.csv", encoding="utf-8-sig", newline="") as fh:
        for r in csv.DictReader(fh):
            if int(r["GlobalRank"]) > 30000:
                break
            host = (r["Domain"] or "").strip().lower()
            if re.fullmatch(r"[a-z0-9.-]+", host) and "." in host:
                add(rows, f"https://{host}/", 0, "majestic_top30k", "independent"); n += 1
    audit["sources"]["majestic_top30k"] = {"rows": n, "labels": {"0": n}}
    # --- destroylist content-active domains -> host-only URLs (scheme assumed https)
    d = json.load(open(RAW / "hf/destroy_content_active.json"))
    for dom in d:
        add(rows, f"https://{dom.strip().lower()}/", 1, "destroylist", "independent", {"assumed_scheme": True})
    audit["sources"]["destroylist"] = {"rows": len(d), "labels": {"1": len(d)}, "note": "domains only; https:// assumed"}
    # --- Common Crawl
    cc_pages = {}
    for role, pat in [("pool", "cc_train_*.parquet"), ("independent", "cc_independent_*.parquet")]:
        parts = sorted((RAW / "cc").glob(pat))
        df = pd.concat([pd.read_parquet(f) for f in parts])
        # keep at most 2 URLs per registrable domain per shard, then a fixed-size sample
        df = df.groupby(["shard", "registered_domain"], sort=False).head(2)
        target = 260000 if role == "pool" else 50000
        if len(df) > target:
            df = df.sample(target, random_state=7)
        for u, dom, pg in zip(df.url, df.registered_domain, df.domain_pages_in_shard):
            cc_pages[u] = int(pg)
            add(rows, u, 0, "cc", role, {"cc_domain_pages": int(pg)})
        audit["sources"][f"cc_{role}"] = {"shards": [int(f.stem.split("_")[-1]) for f in parts], "rows": int(len(df))}
    # --- Common Crawl home pages (second pass, one per domain)
    for role, pat in [("pool", "cchome_train_*.parquet"), ("independent", "cchome_independent_*.parquet")]:
        df = pd.concat([pd.read_parquet(f) for f in sorted((RAW / "cc").glob(pat))])
        target = 150000 if role == "pool" else 30000
        if len(df) > target:
            df = df.sample(target, random_state=8)
        for u, pg in zip(df.url, df.domain_pages_in_shard):
            add(rows, u, 0, "cc_home", role, {"cc_domain_pages": int(pg)})
        audit["sources"][f"cc_home_{role}"] = {"rows": int(len(df))}
    # --- GitHub curated lists
    link = re.compile(r"\((https?://[^)\s]+)\)")
    gh = set()
    for f in (RAW / "gh").glob("*.md"):
        for u in link.findall(f.read_text("utf-8", "replace")):
            gh.add(u)
    for u in sorted(gh):
        add(rows, u, 0, "github_curated", "independent")
    audit["sources"]["github_curated"] = {"rows": len(gh)}
    # round 5's hand-written curated_hard list is not in the repository: diagnostic only, skipped when absent
    _hard = Path(ROOT + "/data/round6/work/data/curated_hard_legit.txt")
    for line in (open(_hard) if _hard.exists() else []):
        u = line.strip()
        if u and not u.startswith("#"):
            add(rows, u, 0, "curated_hard", "diagnostic")
    if SMOKE_ROWS:
        groups = collections.defaultdict(list)
        for r in rows:
            groups[(r["source"], r["role"], r["label"])].append(r)
        rows = [r for g in groups.values() for r in random.Random(3).sample(g, min(SMOKE_ROWS, len(g)))]
    print("loaded", len(rows), flush=True)

    t = time.time()
    chunks = [rows[i:i + 5000] for i in range(0, len(rows), 5000)]
    from multiprocessing import Pool
    with Pool(min(int(os.environ.get("PG_WORKERS", "12")), os.cpu_count() or 1)) as pool:  # Windows spawns workers: everything that loads data stays inside main()
        res = [x for part in pool.imap(feat, chunks, chunksize=1) for x in part]
    print("featurised", time.time() - t, flush=True)

    recs, dropped = [], collections.Counter()
    for r, f in zip(rows, res):
        if f is None:
            dropped[(r["source"], "no_scheme" if not SCHEME.match(r["raw"].strip()) else "parse_error", r["label"])] += 1
            continue
        norm, served, reg, host, shape, hq, scheme, vec, ctext = f
        recs.append({**{k: v for k, v in r.items() if k != "raw"}, "url": norm, "served_url": served, "registrable_domain": reg, "hostname": host,
                     "shape": shape, "has_query": hq, "scheme": scheme, "vec": vec, **({"char_text": ctext} if CHAR_TEXT else {})})
    df = pd.DataFrame(recs)
    audit["steps"].append({"step": "scheme/parse filter", "dropped": {f"{a}|{b}|{c}": v for (a, b, c), v in dropped.items()}})

    # overlap between sources, before any dedupe
    srcs = sorted(df.source.unique())
    us = {s_: set(df.url[df.source == s_]) for s_ in srcs}
    ds = {s_: set(df.registrable_domain[df.source == s_]) for s_ in srcs}
    audit["source_overlap"] = {"urls": {f"{a}|{b}": len(us[a] & us[b]) for i, a in enumerate(srcs) for b in srcs[i + 1:] if us[a] & us[b]},
                               "registrable_domains": {f"{a}|{b}": len(ds[a] & ds[b]) for i, a in enumerate(srcs) for b in srcs[i + 1:] if ds[a] & ds[b]},
                               "unique_urls": {a: len(us[a]) for a in srcs}, "unique_domains": {a: len(ds[a]) for a in srcs}}
    # exact duplicates within a source; conflicting labels across all sources
    n0 = len(df)
    df = df.drop_duplicates(["url", "source", "label"])
    lab = df.groupby("url").label.nunique()
    conflict = set(lab[lab > 1].index)
    audit["steps"].append({"step": "dedupe", "within_source_duplicates": n0 - len(df), "conflicting_urls_dropped": len(conflict),
                           "conflict_rows": int(df.url.isin(conflict).sum())})
    df = df[~df.url.isin(conflict)]
    # a URL in two sources with the same label: keep it once, preferring pool sources first
    order = {"phiusiil": 0, "phdb_inactive": 1, "ealvaradob": 2, "phishtank": 2, "cc": 3, "cc_home": 3, "phdb_active": 4, "pirocheto": 5, "destroylist": 6, "github_curated": 7, "majestic_top30k": 7, "curated_hard": 8}
    df["o"] = df.source.map(order)
    n0 = len(df); df = df.sort_values("o").drop_duplicates("url"); audit["steps"].append({"step": "cross-source duplicates", "dropped": n0 - len(df)})

    # Phishing domain set for cleaning the Common Crawl legitimate rows
    phish_domains = set(df[df.label == 1].registrable_domain)
    for line in open(RAW / "phdb/phishing-domains-ACTIVE.txt", errors="replace"):
        h = line.strip().lower()
        if h and not h.startswith("#"):
            ext = _EXTRACTOR(h)
            phish_domains.add(f"{ext.domain}.{ext.suffix}" if ext.suffix and ext.domain else h)
    for h in json.load(open(RAW / "hf/destroy_active_domains.json")):
        phish_domains.add(str(h).strip().lower())
    from phishguard_detection.features import trusted_domains
    trusted = trusted_domains()
    ccm = df.source.isin(["cc", "cc_home"]) & df.registrable_domain.isin(phish_domains) & ~df.registrable_domain.isin(trusted) & (df.cc_domain_pages.fillna(0) < 1000)
    audit["steps"].append({"step": "cc rows on domains listed as phishing (<1000 pages, not a brand domain) dropped", "rows": int(ccm.sum())})
    df = df[~ccm]

    # per-domain caps
    pool = df[df.role == "pool"]
    n0 = len(pool)
    pool = pool.sample(frac=1, random_state=11).groupby(["source", "label", "registrable_domain"], sort=False).head(5)
    audit["steps"].append({"step": "pool cap 5 per source/label/registrable domain", "dropped": n0 - len(pool)})
    pool_domains = set(pool.registrable_domain)
    ind = df[df.role == "independent"]
    n0 = len(ind)
    ind = ind[~ind.registrable_domain.isin(pool_domains)]
    audit["steps"].append({"step": "independent rows on any pool domain dropped (domain leakage)", "dropped": n0 - len(ind)})
    n0 = len(ind)
    ind = ind.sample(frac=1, random_state=12).groupby(["source", "label", "registrable_domain"], sort=False).head(3)
    audit["steps"].append({"step": "independent cap 3 per source/label/domain", "dropped": n0 - len(ind)})
    diag = df[df.role == "diagnostic"]
    out = pd.concat([pool, ind, diag]).drop(columns=["o"])
    X = np.array(out.vec.tolist(), dtype=np.float64)
    out = out.drop(columns=["vec"]).reset_index(drop=True)
    np.save(OUT / "X.npy", X)
    out.to_parquet(OUT / "rows.parquet", index=False)
    summ = out.groupby(["role", "source", "label", "shape"]).size().rename("rows").reset_index()
    audit["final_counts"] = summ.to_dict("records")
    audit["licenses"] = LICENSES
    json.dump(audit, open(OUT / "build_audit.json", "w"), indent=1, default=str)
    print(summ.to_string())


if __name__ == "__main__":
    main()
