"""Build dist/kaggle/PhishGuard-round9-kaggle.zip: the code round 9 needs (round 6 and round 8 files it imports, detection with the new
char_model.py) and the frozen data, under one top folder PhishGuard/; and copy the notebook next to it as dist/kaggle/round9_kaggle.ipynb.
Upload the ZIP as a private Kaggle dataset (PhishTank terms); round9_kaggle.ipynb finds it.

usage: python training/round9/make_kaggle_dataset.py        (from anywhere)
"""
import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "dist" / "kaggle" / "PhishGuard-round9-kaggle.zip"
CODE = ["detection", "threat_intelligence", "ml_training_kit/scripts", "training/round6", "training/round8", "training/round9", "models/xgb-multisource-v1"]
DATA = ["data/round6/raw", "data/day1/phishtank.csv.gz", "data/day1/majestic_million.csv"]
SKIP_DIRS = {"__pycache__", "tests", ".pytest_cache", ".venv", "node_modules", ".claude", ".git"}
SKIP_NAMES = {"CLAUDE.md", ".env", "credentials.json"}


def wanted(path: Path) -> bool:
    parts = path.relative_to(ROOT).parts
    return not (SKIP_DIRS & set(parts) or path.suffix in {".pyc", ".pem", ".key"} or path.name in SKIP_NAMES or path.name.startswith(".env")
                or any(p.endswith(".egg-info") for p in parts))


files = []
for item in CODE + DATA:
    p = ROOT / item
    assert p.exists(), f"missing {item}"
    files += [f for f in ([p] if p.is_file() else sorted(p.rglob("*"))) if f.is_file() and wanted(f)]
OUT.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        rel = f.relative_to(ROOT).as_posix()
        # shell scripts must have LF line endings on Linux; everything else (models are hash-checked) goes in byte for byte
        z.writestr(zipfile.ZipInfo.from_file(f, "PhishGuard/" + rel), f.read_bytes().replace(b"\r\n", b"\n") if f.suffix == ".sh" else f.read_bytes(),
                   compress_type=zipfile.ZIP_DEFLATED)
shutil.copy2(Path(__file__).with_name("round9_kaggle.ipynb"), OUT.parent / "round9_kaggle.ipynb")
print(f"{OUT.relative_to(ROOT)}: {len(files)} files, {OUT.stat().st_size / 1e6:.1f} MB; notebook copied to dist/kaggle/round9_kaggle.ipynb")
