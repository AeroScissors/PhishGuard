"""Zip the round 8 results: export folder, eval8, selection, character report, run records, audits and logs. Never data or scratch models.

usage: python package8.py OUT_ZIP
"""
import sys
import zipfile
from pathlib import Path

from common8 import B, W

out = Path(sys.argv[1])
keep = [Path(W) / "export", Path(W) / "eval8.json", Path(W) / "selection.json", Path(W) / "char_report.json", Path(W) / "split_audit.log",
        Path(W) / "logs", Path(B) / "build_audit.json", Path(B) / "split_audit.json"]
files = [f for k in keep if k.exists() for f in ([k] if k.is_file() else sorted(k.rglob("*"))) if f.is_file()]
files += sorted(Path(W, "runs").glob("*/val.json"))
out.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        z.write(f, "round8-results/" + f.relative_to(Path(W).parent).as_posix())
print(f"{out}: {len(files)} files, {out.stat().st_size / 1e6:.1f} MB")
