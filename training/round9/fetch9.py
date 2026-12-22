"""First step of round 9: download PhishTank's verified online list, as text, for the fresh phishing set (see the amendment in README.md).
Same endpoint, https only and user agent as training/day1/README.md. No listed address is ever opened. Stops with an error if the download
fails, so that a failure costs minutes, not a run. Writes fresh/phishtank-online-valid.csv.gz and fresh/download.json (source name, URL, SHA-256,
size, UTC download time). Skipped if both exist.

usage: python fetch9.py
"""
import datetime
import gzip
import hashlib
import json
import os
import sys
import urllib.request

from build_fresh9 import served_domain
from common9 import FEED, FRESH, SOURCE

from phishguard_ti.providers import PhishTankProvider

LIMIT = 300_000_000
gz, meta = FRESH / "phishtank-online-valid.csv.gz", FRESH / "download.json"
if gz.is_file() and meta.is_file():
    print("PhishTank list already downloaded:", json.loads(meta.read_text(encoding="utf-8")))
    sys.exit(0)
FRESH.mkdir(parents=True, exist_ok=True)
try:
    req = urllib.request.Request(FEED, headers={"User-Agent": "phishtank/PhishGuard"})  # noqa: S310  (fixed https address)
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
        if not resp.geturl().startswith("https://"):
            raise RuntimeError(f"redirected away from https ({resp.geturl().split(':')[0]})")
        data = resp.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise RuntimeError(f"more than {LIMIT} bytes")
    links = PhishTankProvider().parse(gzip.decompress(data)).urls  # also proves it is the CSV and not an error page
    listed = len(links)
    if listed < 1000:
        raise RuntimeError(f"only {listed} verified online links; not the expected list")
except Exception as exc:  # noqa: BLE001 - any failure stops the run with one clear line
    sys.exit(f"ERROR: could not download the PhishTank list ({FEED}): {type(exc).__name__}: {exc}\n"
             "Round 9 needs it for check (e). Turn Internet on (Kaggle) and run again; nothing was built.")
# An early, rough stop (the exact exclusion needs rows.parquet, after the 30-minute dataset build): the dataset holds the Day 1 PhishTank snapshot's
# domains, so links on domains outside it are an upper bound of what check (e) can use. A smoke run only warns (its dataset is a small sample).
day1 = {d for s, d in filter(None, map(served_domain, PhishTankProvider().parse(gzip.decompress((FRESH.parents[1] / "day1" / "phishtank.csv.gz").read_bytes())).urls))}
outside = sum(1 for x in set(links) if (r := served_domain(x)) is not None and r[1] not in day1)
if outside < 200:  # the plan's minimum (second amendment)
    msg = f"only {outside} of today's {listed} PhishTank links are on domains outside the Day 1 snapshot; check (e) needs at least 200 fresh links"
    if os.environ.get("PG_SMOKE") != "1":
        sys.exit(f"ERROR: {msg}. Run again when PhishTank has listed more new sites; nothing was built.")
    print(f"WARNING (smoke only): {msg}; the full run would stop here.")
gz.write_bytes(data)
rec = {"source": SOURCE, "url": FEED, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "verified_online_links": listed, "links_on_domains_outside_day1_snapshot": outside,
       "downloaded_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}
meta.write_text(json.dumps(rec, indent=1), encoding="utf-8")
print("downloaded the PhishTank list (text only):", rec)
