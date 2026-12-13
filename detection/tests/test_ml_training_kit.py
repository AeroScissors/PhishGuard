"""The ML training kit must compute exactly the server's feature values.

Builds ML_TRAINING_KIT.zip from this repository, unpacks it and runs the kit's
own parity check and featuriser. Fails if the kit's copies of the server files
drift, if the kit's requirements stop matching the server's pinned versions,
or if the kit's scripts stop working. No model is trained.
"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "scripts" / "build_ml_training_kit.py"


@pytest.fixture(scope="module")
def kit(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("kit")
    zpath = out / "ML_TRAINING_KIT.zip"
    subprocess.run([sys.executable, str(BUILD), "--out", str(zpath)], check=True, capture_output=True, text=True)
    with zipfile.ZipFile(zpath) as zf:
        names = zf.namelist()
        assert all(n.startswith("ML_TRAINING_KIT/") for n in names)
        assert not [n for n in names if "__pycache__" in n or n.endswith(".pyc")], "compiled files in the kit"
        zf.extractall(out)
    return out / "ML_TRAINING_KIT"


def test_kit_contains_the_documented_files(kit: Path):
    for rel in ["README.md", "ML_TRAINING_HANDOVER.md", "MODEL_INTEGRATION_SPEC.md", "requirements.txt",
                "feature_schema.json", "KIT_MANIFEST.json", "notebooks/kaggle_training_template.ipynb",
                "examples/example_training_input.csv", "examples/example_features.csv",
                "examples/parity_vectors.json", "examples/manifest.example.json",
                "scripts/check_parity.py", "scripts/featurize.py", "scripts/train_example.py",
                "scripts/make_manifest.py", "scripts/verify_artifact.py", "scripts/predict_example.py",
                "scripts/make_test_fixture.py", "phishguard_detection/data/brands.json"]:
        assert (kit / rel).is_file(), rel
    json.loads((kit / "notebooks" / "kaggle_training_template.ipynb").read_text(encoding="utf-8"))


def test_vendored_files_are_identical_to_the_server(kit: Path):
    manifest = json.loads((kit / "KIT_MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["feature_count"] == 63
    for rel in manifest["vendored_files_sha256"]:
        server_copy = ROOT / "detection" / rel
        assert (kit / rel).read_bytes() == server_copy.read_bytes(), rel


def test_kit_parity_check_passes(kit: Path):
    r = subprocess.run([sys.executable, str(kit / "scripts" / "check_parity.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_parity_vectors_match_server_extraction(kit: Path):
    from phishguard_detection import FEATURE_NAMES, extract_features

    data = json.loads((kit / "examples" / "parity_vectors.json").read_text(encoding="utf-8"))
    assert data["feature_names"] == list(FEATURE_NAMES)
    for case in data["cases"]:
        assert extract_features(case["url"]).vector == case["vector"], case["url"]


def test_featurize_uses_the_extension_url_form(kit: Path, tmp_path: Path):
    src = tmp_path / "in.csv"
    src.write_text("url,label\nhttps://user:pw@Login.Example.TEST:443/a#frag,1\n", encoding="utf-8")
    out = tmp_path / "out.csv"
    r = subprocess.run([sys.executable, str(kit / "scripts" / "featurize.py"), str(src), str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    row = next(csv.DictReader(out.open(encoding="utf-8")))
    from phishguard_detection import extract_features

    expected = extract_features("https://login.example.test/a")
    assert float(row["has_credentials"]) == 0.0
    assert float(row["url_length"]) == expected.values["url_length"]


def test_requirements_pin_the_server_versions(kit: Path):
    manifest = json.loads((kit / "KIT_MANIFEST.json").read_text(encoding="utf-8"))
    req = (kit / "requirements.txt").read_text(encoding="utf-8")
    for name, ver in manifest["server_package_versions"].items():
        assert f"{name}=={ver}" in req, name
