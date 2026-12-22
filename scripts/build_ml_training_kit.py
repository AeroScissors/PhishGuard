#!/usr/bin/env python3
"""Builds ML_TRAINING_KIT.zip: everything an ML developer needs to train a
PhishGuard-compatible model on their own machine or in a Kaggle CPU notebook,
without the rest of the application.

The feature extraction, artifact checks and model provider in the kit are
byte-for-byte copies of the server's code, so a model trained with the kit sees
exactly the feature values the server computes. The build also records the
server's feature vectors for a set of sample URLs; the kit's check_parity.py
recomputes them and fails on any difference.

Usage (from the repository root, with ./detection installed):

    python scripts/build_ml_training_kit.py --out dist/ML_TRAINING_KIT.zip

Nothing here trains a model or contacts the network.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIT_SRC = ROOT / "ml_training_kit"
DETECTION = ROOT / "detection" / "phishguard_detection"
KIT_VERSION = "2.1.0"

# Files copied unchanged from the server's detection package.
VENDORED = [
    "schema.py",
    "url_parsing.py",
    "features.py",
    "verdicts.py",
    "data/brands.json",
    "data/brand_label_exceptions.json",
    "data/tld_risk.json",
    "data/hosting_platforms.json",
    "providers/base.py",
    "providers/char_model.py",
    "providers/artifacts.py",
    "providers/sklearn_provider.py",
    "providers/model_engines.py",
    "providers/tree_ensemble.py",
    "providers/tree_export.py",
    "providers/xgboost_model.py",
]

PKG_INIT = '''"""PhishGuard feature extraction, copied unchanged from the PhishGuard server
(detection/phishguard_detection) for the ML training kit. Do not edit these
files: a model is only compatible if it sees exactly the server's values.
See KIT_MANIFEST.json for the source commit and file checksums."""

from .schema import FEATURE_NAMES, FEATURE_SCHEMA, FEATURE_SCHEMA_VERSION, schema_as_dict
from .features import FeatureSet, extract_features
from .url_parsing import URLParseError, UnsupportedSchemeError, parse_url

__all__ = ["FEATURE_NAMES", "FEATURE_SCHEMA", "FEATURE_SCHEMA_VERSION", "schema_as_dict",
           "FeatureSet", "extract_features", "URLParseError", "UnsupportedSchemeError", "parse_url"]
'''

PROVIDERS_INIT = '''"""Model artifact checks, loaders, exporters and the model provider, copied unchanged from the server."""
'''

# Extra URLs (all on reserved or documentation domains) whose server feature
# vectors are recorded for the parity check, chosen to exercise every feature.
PARITY_EXTRA_URLS = [
    "http://192.0.2.10/login",
    "http://3221225994/secure",
    "http://0xC0.0x00.0x02.0x0B/x",
    "http://[2001:db8::1]/account",
    "https://xn--pypal-4ve.example/signin",
    "https://раypal.example/login",
    "http://user:secret@login.example.test:8443/a/b/c?x=1&y=2",
    "https://www.example.com/path%2520double%20encoded",
    "https://redirect.example.test/out?to=https%3A%2F%2Fphish.example.test%2Fverify",
    "https://bit.ly/3example",
    "https://accounts.google.com/signin/v2/identifier",
    "https://paypa1-login.example.top/webscr?cmd=_login",
    "https://secure-update.microsoft-account.example.xyz/verify/session",
    "https://example.co.uk/",
    "example.org/no-scheme",
    "HTTPS://WWW.EXAMPLE.COM/UPPER?Q=1#fragment",
    "https://login.example.test/" + "a" * 300,
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_commit() -> str:
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
        dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--", "detection"], capture_output=True, text=True, check=True)
        return out.stdout.strip() + ("+uncommitted-detection-changes" if dirty.stdout.strip() else "")
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def pinned_versions() -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in (ROOT / "deploy" / "backend" / "constraints.txt").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "==" in line:
            name, ver = line.split("==", 1)
            pins[name.lower()] = ver
    return pins


def build_tree(dest: Path) -> dict:
    sys.path.insert(0, str(ROOT / "detection"))
    from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features
    from phishguard_detection.schema import schema_as_dict

    # 1. Hand-written kit files (docs, scripts, examples, notebook).
    shutil.copytree(KIT_SRC, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "build", ".ipynb_checkpoints"))

    # 2. The server's extraction code, unchanged.
    pkg = dest / "phishguard_detection"
    for rel in VENDORED:
        target = pkg / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(DETECTION / rel, target)
    (pkg / "__init__.py").write_text(PKG_INIT, encoding="utf-8")
    (pkg / "providers" / "__init__.py").write_text(PROVIDERS_INIT, encoding="utf-8")

    # 3. Machine-readable schema.
    schema = schema_as_dict()
    schema["vector"] = {
        "length": len(FEATURE_NAMES),
        "dtype": "float64",
        "bool_encoding": {"true": 1.0, "false": 0.0},
        "int_encoding": "the integer value as a float",
        "missing_values": "never: every feature is always computed",
        "label": {"column": "label", "1": "phishing", "0": "legitimate"},
    }
    (dest / "feature_schema.json").write_text(json.dumps(schema, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # 4. Server feature vectors for the parity check.
    urls = [row["url"] for row in csv.DictReader((KIT_SRC / "examples" / "example_training_input.csv").open(encoding="utf-8"))]
    urls += PARITY_EXTRA_URLS
    cases = []
    for url in urls:
        fs = extract_features(url)
        cases.append({"url": url, "vector": fs.vector})
    (dest / "examples" / "parity_vectors.json").write_text(json.dumps(
        {"feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_names": list(FEATURE_NAMES),
         "note": "Feature vectors computed by the PhishGuard server's own code when this kit was built.",
         "cases": cases}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    # 5. The featurised example, written by the kit's own featurize.py.
    subprocess.run([sys.executable, str(dest / "scripts" / "featurize.py"),
                    str(dest / "examples" / "example_training_input.csv"), str(dest / "examples" / "example_features.csv")],
                   check=True, capture_output=True)

    # 6. Provenance and checksums.
    pins = pinned_versions()
    manifest = {
        "kit_version": KIT_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_count": len(FEATURE_NAMES),
        "source_commit": git_commit(),
        "server_python": "3.12",
        "server_package_versions": {k: pins[k] for k in ("scikit-learn", "skops", "xgboost-cpu", "numpy", "scipy", "joblib", "threadpoolctl", "tldextract", "idna") if k in pins},
        "vendored_files_sha256": {f"phishguard_detection/{rel}": sha256(DETECTION / rel) for rel in VENDORED},
        "parity_cases": len(cases),
    }
    (dest / "KIT_MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def check_requirements(dest: Path, manifest: dict) -> None:
    """The kit's requirements.txt must pin the same versions the server runs."""
    req = {}
    for line in (dest / "requirements.txt").read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if "==" in line:
            name, ver = line.split("==", 1)
            req[name.strip().lower()] = ver.strip()
    for name, ver in manifest["server_package_versions"].items():
        if req.get(name) != ver:
            raise SystemExit(f"requirements.txt pins {name}=={req.get(name)} but the server runs {name}=={ver}")


def zip_tree(src: Path, out: Path, top: str) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(src.rglob("*")):
            # The build runs the parity check inside the tree, which leaves
            # compiled bytecode behind; it must not ship in the kit.
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            if path.is_file():
                info = zipfile.ZipInfo(f"{top}/{path.relative_to(src).as_posix()}", date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o755 if path.suffix == ".py" and path.parent.name == "scripts" else 0o644) << 16
                zf.writestr(info, path.read_bytes())


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", type=Path, default=ROOT / "dist" / "ML_TRAINING_KIT.zip")
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "ML_TRAINING_KIT"
        manifest = build_tree(tree)
        check_requirements(tree, manifest)
        zip_tree(tree, args.out, "ML_TRAINING_KIT")
    print(json.dumps({"written": str(args.out), "bytes": args.out.stat().st_size, **{k: manifest[k] for k in ("kit_version", "feature_schema_version", "source_commit", "parity_cases")}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
