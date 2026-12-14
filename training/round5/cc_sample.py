"""Sample legitimate-candidate URLs from Common Crawl's URL index (CC-MAIN-2026-25).

Reads 4 columns of each shard through ranged HTTP reads, keeps successful HTML
captures, and keeps up to PER_DOMAIN random URLs per registrable domain that
has at least MIN_PAGES captures in that shard. URL text only: nothing is fetched
from the sites themselves.
"""
import sys, time, json
import numpy as np, pyarrow as pa, pyarrow.parquet as pq, pyarrow.compute as pc
from huggingface_hub import HfFileSystem

out_dir, role = sys.argv[1], sys.argv[2]
shards = [int(x) for x in sys.argv[3].split(",")]
PER_DOMAIN, MIN_PAGES = 4, 20
fs = HfFileSystem()
for s in shards:
    path = f"datasets/open-index/ccrawl-urls/data/CC-MAIN-2026-25/part-{s:05d}.parquet"
    t = time.time()
    f = pq.ParquetFile(fs.open(path, "rb", block_size=16 * 1024 * 1024))
    tb = f.read(columns=["url", "fetch_status", "content_mime_type", "url_host_registered_domain", "fetch_time"])
    n_all = tb.num_rows
    mask = pc.and_(pc.equal(tb["fetch_status"], 200), pc.equal(tb["content_mime_type"], "text/html"))
    tb = tb.filter(mask)
    df = tb.select(["url", "url_host_registered_domain", "fetch_time"]).to_pandas()
    del tb
    df = df.rename(columns={"url_host_registered_domain": "registered_domain"})
    df = df[df.registered_domain != ""]
    counts = df.registered_domain.value_counts()
    keep = counts[counts >= MIN_PAGES].index
    df = df[df.registered_domain.isin(keep)]
    rng = np.random.default_rng(1000 + s)
    df["r"] = rng.random(len(df))
    df = df.sort_values("r").groupby("registered_domain", sort=False).head(PER_DOMAIN)
    df["domain_pages_in_shard"] = df.registered_domain.map(counts).astype("int32")
    df["shard"] = s
    df["role"] = role
    df["fetch_time"] = df.fetch_time.astype(str)
    df.drop(columns="r").to_parquet(f"{out_dir}/cc_{role}_{s:05d}.parquet", index=False)
    print(json.dumps({"shard": s, "rows_in_shard": n_all, "html200": int(mask.true_count) if hasattr(mask,'true_count') else None,
                      "domains_kept": int(len(keep)), "sampled": int(len(df)), "secs": round(time.time() - t, 1)}), flush=True)
