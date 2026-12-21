"""Round 6: cc_sample.py and cc_home.py in one read per shard (about 138 MB of
columns per shard instead of two reads). Same filters, seeds and output files
as the two round-5 scripts. URL text only: nothing is fetched from the sites.

usage: python cc_both.py OUT_DIR ROLE SHARDS   (ROLE train|independent, SHARDS 0,10,20)
"""
import json
import os
import sys
import time

import numpy as np
import pyarrow.compute as pc
import pyarrow.parquet as pq
from huggingface_hub import HfFileSystem

out_dir, role = sys.argv[1], sys.argv[2]
shards = [int(x) for x in sys.argv[3].split(",")]
PER_DOMAIN, MIN_PAGES = 4, 20
fs = HfFileSystem()
for s in shards:
    if all(os.path.exists(f"{out_dir}/{k}_{role}_{s:05d}.parquet") for k in ("cc", "cchome")):
        continue  # already downloaded: lets an interrupted run resume
    t = time.time()
    f = pq.ParquetFile(fs.open(f"datasets/open-index/ccrawl-urls/data/CC-MAIN-2026-25/part-{s:05d}.parquet", "rb", block_size=16 * 1024 * 1024))
    tb = f.read(columns=["url", "fetch_status", "content_mime_type", "url_host_registered_domain", "fetch_time"])
    n_all = tb.num_rows
    tb = tb.filter(pc.and_(pc.equal(tb["fetch_status"], 200), pc.equal(tb["content_mime_type"], "text/html")))
    df = tb.select(["url", "url_host_registered_domain", "fetch_time"]).to_pandas().rename(columns={"url_host_registered_domain": "registered_domain"})
    del tb
    df = df[df.registered_domain != ""]
    counts = df.registered_domain.value_counts()

    # cc_sample.py: up to PER_DOMAIN random pages per domain with >= MIN_PAGES captures
    keep = counts[counts >= MIN_PAGES].index
    sm = df[df.registered_domain.isin(keep)].copy()
    sm["r"] = np.random.default_rng(1000 + s).random(len(sm))
    sm = sm.sort_values("r").groupby("registered_domain", sort=False).head(PER_DOMAIN)
    sm["domain_pages_in_shard"] = sm.registered_domain.map(counts).astype("int32")
    sm["shard"], sm["role"], sm["fetch_time"] = s, role, sm.fetch_time.astype(str)
    sm.drop(columns="r").to_parquet(f"{out_dir}/cc_{role}_{s:05d}.parquet", index=False)

    # cc_home.py: one home page per domain with >= 20 captures
    home = df[df.url.str.match(r"^https?://[^/?#]+/$")][["url", "registered_domain"]]
    home = home[home.registered_domain.map(counts) >= 20]
    home = home.sample(frac=1, random_state=s).groupby("registered_domain", sort=False).head(1)
    home["domain_pages_in_shard"] = home.registered_domain.map(counts).astype("int32")
    home["shard"], home["role"] = s, role
    home.to_parquet(f"{out_dir}/cchome_{role}_{s:05d}.parquet", index=False)
    print(json.dumps({"shard": s, "rows_in_shard": n_all, "domains_kept": int(len(keep)), "sampled": int(len(sm)),
                      "home": int(len(home)), "secs": round(time.time() - t, 1)}), flush=True)
