"""Round 10 collection: python training/round10/collect10.py trainval | test
Writes OUT/<part>.parquet: one link per registrable domain with its label, the day it was listed or crawled, the domain's age on that
day (NaN if none) and v1's score. The test part can only be collected once its window has closed (training/round10/README.md)."""
import datetime as dt
import gzip
import itertools
import json
import random
import re
import sys

import pandas as pd
import pyarrow.parquet as pq
from common10 import OUT, ROOT, SMOKE, UTC, Registry, cert_polska, crawl_sites, domain_of, host_of, link, phishtank, v1_scores

from phishguard_ti.providers import PhishTankProvider

RAW, DAY1 = ROOT / "data/round6/raw", ROOT / "data/day1"
day = lambda s: dt.datetime.fromisoformat(s).replace(tzinfo=UTC)  # noqa: E731
TRAIN_FROM, TRAIN_TO = day("2026-06-22"), day("2026-12-16")
TEST_FROM, TEST_TO, MIN_PHISHING = (day("2026-12-17"), day("2026-12-22"), 60) if SMOKE else (day("2026-12-23"), day("2027-01-06"), 3000)
N_PHISHING, N_LEGIT, MIN_NEW_LEGIT, MAX_EXTRA = (60, 120, 2, 100) if SMOKE else (3000, 6000, 300, 30_000)
PHISHING_SHARE = 0.35


def excluded_domains():
    """Every registrable domain in the Round 6 sources, sampled into that dataset or not (so a superset of it)."""
    cache = ROOT / "data/round10-shared/excluded_domains.txt"
    if cache.exists():
        return set(cache.read_text(encoding="utf-8").split())
    domains, hosts = set(), set()
    for f in sorted((RAW / "cc").glob("*.parquet")):
        domains.update(pq.read_table(f, columns=["registered_domain"]).column(0).unique().to_pylist())
    for f in (RAW / "phdb").glob("phishing-links-*.txt"):
        with open(f, encoding="utf-8", errors="replace") as fh:
            hosts.update(host_of(x.strip()) for x in fh)
    hosts.update(map(host_of, pd.read_parquet(RAW / "hf/phiusiil_meta.parquet", columns=["phiusiil_url"]).phiusiil_url))
    hosts.update(host_of(x["text"]) for x in json.loads((RAW / "hf/ealvaradob_urls.json").read_text(encoding="utf-8")))
    for f in (RAW / "hf").glob("pirocheto_*.parquet"):
        hosts.update(map(host_of, pd.read_parquet(f, columns=["url"]).url))
    hosts.update(x.strip().lower() for x in json.loads((RAW / "hf/destroy_content_active.json").read_text(encoding="utf-8")))
    for f in (RAW / "gh").glob("*.md"):
        hosts.update(map(host_of, re.findall(r"\((https?://[^)\s]+)\)", f.read_text("utf-8", "replace"))))
    hosts.update(map(host_of, PhishTankProvider().parse(gzip.decompress((DAY1 / "phishtank.csv.gz").read_bytes())).urls))
    m = pd.read_csv(DAY1 / "majestic_million.csv", usecols=["GlobalRank", "Domain"])
    hosts.update(m.Domain[m.GlobalRank <= 30_000].str.lower())
    domains.update(map(domain_of, hosts))
    domains.discard("")
    domains.discard(None)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("\n".join(sorted(domains)), encoding="utf-8")
    return domains


def first_listings(rows, source):
    """{domain: its earliest link}, so a site counts only on the day it was first listed. Rows come oldest first."""
    first = {}
    for url, seen in rows:
        d = domain_of(url)
        if d and d not in first:
            first[d] = {"domain": d, "url": url, "source": source, "label": 1, "seen": seen if seen.tzinfo else seen.replace(tzinfo=UTC)}
    return first


def with_features(sites):
    """The sites whose link can be parsed, with v1's features (slow, so only for chosen sites)."""
    for s in sites:
        r = link(s["url"])
        if r and r["domain"] == s["domain"]:
            yield {**s, **r}


def legit_sites(stream, wants):
    """One site per wanted kind ("home" or "deep"), so the share of home pages is exact."""
    for want in wants:
        yield next(s[want] for s in stream if want in s)


def finish(rows, registry, path, audit):
    registry.look_up(r["domain"] for r in rows if not r["shared"])
    df = pd.DataFrame([{k: v for k, v in r.items() if k != "vector"} for r in rows])
    df["age"], df["v1"] = [registry.age(r) for r in rows], v1_scores([r["vector"] for r in rows])
    df["lookup"] = ["shared_hosting" if r["shared"] else registry.known[r["domain"]]["status"] for r in rows]
    assert df.domain.is_unique, "a domain appears twice"
    df.to_parquet(path, index=False)
    audit |= {"rows": len(df), "phishing": int(df.label.sum()), "home_share": df.groupby("label").home.mean().to_dict(), "sources": df.source.value_counts().to_dict(),
              "age_found": df.groupby("label").age.apply(lambda a: float(a.notna().mean())).to_dict(), "lookups": df.lookup.value_counts().to_dict(), "smoke": SMOKE}
    path.with_suffix(".audit.json").write_text(json.dumps(audit, indent=1, default=str), encoding="utf-8")
    print(json.dumps(audit, indent=1, default=str))


def trainval():
    old, (cert_rows, cert_sha) = excluded_domains(), cert_polska()
    cert, (pt_rows, _) = first_listings(((f"https://{d}/", t) for d, t in cert_rows), "cert_polska"), phishtank()
    pool = sorted((r for d, r in cert.items() if d not in old and TRAIN_FROM <= r["seen"] < TRAIN_TO), key=lambda r: r["domain"])
    phishing = sorted(itertools.islice(with_features(random.Random(10).sample(pool, len(pool))), N_PHISHING), key=lambda r: r["seen"])
    assert len(phishing) == N_PHISHING, f"only {len(phishing)} usable phishing sites"
    first = OUT / "first-sample/trainval.parquet"  # second amendment: only the legitimate sites were drawn again
    if first.exists():
        kept = pd.read_parquet(first)
        phishing = list(with_features(kept[kept.label == 1].sort_values("seen", kind="stable").to_dict("records")))
        assert len(phishing) == N_PHISHING
    for i, r in enumerate(phishing):
        r["part"] = "validation" if i >= N_PHISHING * 2 // 3 else "train"
    listed = old | set(cert) | {domain_of(u) for u, _ in pt_rows}
    legit = list(legit_sites(crawl_sites("trainval", listed), ["home"] * N_LEGIT))
    for i, r in enumerate(random.Random(10).sample(legit, len(legit))):
        r["part"] = "validation" if i >= N_LEGIT * 2 // 3 else "train"
    print(f"{len(phishing)} phishing sites from {len(pool)} new ones, {len(legit)} legitimate sites", flush=True)
    finish(phishing + legit, Registry(OUT / "rdap.jsonl"), OUT / "trainval.parquet", {"excluded_domains": len(old), "cert_polska_sha256": cert_sha, "cert_polska_pool": len(pool)})


def test():
    end, now = TEST_TO, dt.datetime.now(UTC)
    if (OUT / "test.parquet").exists():
        sys.exit("ERROR: the test part is already collected; it is collected once.")
    if now < end:
        sys.exit(f"ERROR: the test window closes at {end:%Y-%m-%d %H:%M} UTC; nothing was collected.")
    old, (cert_rows, cert_sha), (pt_rows, pt_sha) = excluded_domains(), cert_polska(), phishtank()
    old |= set(pd.read_parquet(OUT / "trainval.parquet", columns=["domain"]).domain)
    cert = first_listings(((f"https://{d}/", t) for d, t in cert_rows), "cert_polska")
    tank = first_listings(sorted(pt_rows, key=lambda r: r[1]), "phishtank")
    new = {d: r for d, r in {**tank, **cert}.items() if d not in old and all(d not in x or x[d]["seen"] >= TEST_FROM for x in (cert, tank))}
    new = {r["domain"]: r for r in with_features(new.values())}
    while sum(r["seen"] < end for r in new.values()) < MIN_PHISHING:
        end += dt.timedelta(days=7)
        if now < end:
            sys.exit(f"ERROR: fewer than {MIN_PHISHING} new phishing sites so far; the window now closes at {end:%Y-%m-%d %H:%M} UTC. Nothing was scored.")
    phishing = sorted((r for r in new.values() if r["seen"] < end), key=lambda r: r["domain"])
    if SMOKE:
        phishing = random.Random(10).sample(phishing, MIN_PHISHING)
    n, home = round(len(phishing) * (1 - PHISHING_SHARE) / PHISHING_SHARE), sum(r["home"] for r in phishing) / len(phishing)
    wants = ["home"] * round(n * home) + ["deep"] * (n - round(n * home))
    random.Random(10).shuffle(wants)
    registry, stream = Registry(OUT / "rdap.jsonl"), crawl_sites("test", old | set(cert) | set(tank))
    legit = list(legit_sites(stream, wants))
    print(f"window {TEST_FROM:%Y-%m-%d} to {end:%Y-%m-%d}: {len(phishing)} phishing sites, {n} legitimate sites, {home:.1%} home pages", flush=True)
    registry.look_up(r["domain"] for r in phishing + legit if not r["shared"])
    is_new, extra, rng = (lambda r: registry.age(r) <= 365), [], random.Random(11)
    while sum(map(is_new, legit + extra)) < MIN_NEW_LEGIT and len(extra) < MAX_EXTRA:  # check (d) only; never in F1, recall or the false-warning rate
        more = list(legit_sites(stream, ["home" if rng.random() < home else "deep" for _ in range(50 if SMOKE else 1000)]))
        registry.look_up(r["domain"] for r in more if not r["shared"])
        extra += more
    for r in phishing + legit:
        r["part"] = "test"
    for r in extra:
        r["part"] = "new_legit_extra"
    finish(phishing + legit + [r for r in extra if is_new(r)], registry, OUT / "test.parquet",
           {"window": [TEST_FROM, end], "cert_polska_sha256": cert_sha, "phishtank_sha256": pt_sha, "extra_sites_looked_up": len(extra)})


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    {"trainval": trainval, "test": test}[sys.argv[1]]()
