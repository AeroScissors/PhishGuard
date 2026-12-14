import time, pyarrow.parquet as pq
from huggingface_hub import HfFileSystem
fs = HfFileSystem()
p = "datasets/open-index/ccrawl-urls/data/CC-MAIN-2026-25/part-00150.parquet"
t=time.time()
f = pq.ParquetFile(fs.open(p, "rb", block_size=8*1024*1024))
print(f.schema_arrow)
print(f.metadata.num_rows, f.metadata.num_row_groups, time.time()-t)
t=time.time()
tb = f.read_row_group(0, columns=["url","fetch_status","content_mime_type","url_host_registered_domain"])
print(tb.num_rows, time.time()-t)
print(tb.slice(0,5).to_pylist())
