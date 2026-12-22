"""Zip the round 9 results: export folder, eval9, selection, character report, fresh-set audit, run records, audits and logs. Never data
(the downloaded PhishTank list is not included) or scratch models.

usage: python package9.py OUT_ZIP
"""
import sys
import zipfile
from pathlib import Path

from common9 import B, W

out = Path(sys.argv[1])
keep = [Path(W) / "export", Path(W) / "eval9.json", Path(W) / "selection.json", Path(W) / "char_report.json", Path(W) / "fresh_audit.json", Path(W) / "split_audit.log",
        Path(W) / "logs", Path(B) / "build_audit.json", Path(B) / "split_audit.json"]
files = [f for k in keep if k.exists() for f in ([k] if k.is_file() else sorted(k.rglob("*"))) if f.is_file()]
files += sorted(Path(W, "runs").glob("*/val.json"))
out.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        z.write(f, "round9-results/" + f.relative_to(Path(W).parent).as_posix())
print(f"{out}: {len(files)} files, {out.stat().st_size / 1e6:.1f} MB")
