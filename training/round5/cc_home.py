"""Second Common Crawl pass: legitimate home pages (path "/" and no query),
one per registrable domain with >= 20 captures in the shard."""
import sys, time, json, re
import numpy as np, pyarrow.parquet as pq, pyarrow.compute as pc
from huggingface_hub import HfFileSystem
out_dir, role = sys.argv[1], sys.argv[2]
shards = [int(x) for x in sys.argv[3].split(",")]
fs = HfFileSystem()
for s in shards:
    t = time.time()
    f = pq.ParquetFile(fs.open(f"datasets/open-index/ccrawl-urls/data/CC-MAIN-2026-25/part-{s:05d}.parquet", "rb", block_size=16 * 1024 * 1024))
    tb = f.read(columns=["url", "fetch_status", "content_mime_type", "url_host_registered_domain"])
    ok = pc.and_(pc.equal(tb["fetch_status"], 200), pc.equal(tb["content_mime_type"], "text/html"))
    tb = tb.filter(ok)
    df = tb.select(["url", "url_host_registered_domain"]).to_pandas().rename(columns={"url_host_registered_domain": "registered_domain"})
    del tb
    df = df[df.registered_domain != ""]
    counts = df.registered_domain.value_counts()
    home = df[df.url.str.match(r"^https?://[^/?#]+/$")]
    home = home[home.registered_domain.map(counts) >= 20]
    home = home.sample(frac=1, random_state=s).groupby("registered_domain", sort=False).head(1)
    home["domain_pages_in_shard"] = home.registered_domain.map(counts).astype("int32"); home["shard"] = s; home["role"] = role
    home.to_parquet(f"{out_dir}/cchome_{role}_{s:05d}.parquet", index=False)
    print(json.dumps({"shard": s, "home": int(len(home)), "secs": round(time.time() - t, 1)}), flush=True)
