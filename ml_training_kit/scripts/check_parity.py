#!/usr/bin/env python3
"""Checks that this kit computes exactly the feature vectors the PhishGuard
server computed when the kit was built (examples/parity_vectors.json), and
that the copied source files are unchanged (KIT_MANIFEST.json).

    python scripts/check_parity.py

Run it once in every new environment (for example a fresh Kaggle notebook)
before featurising a dataset. A difference usually means a different
tldextract or idna version, or an edited file.
"""

from __future__ import annotations

import hashlib
import json
import math
import sys

from _common import KIT_ROOT

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features


def main() -> int:
    problems: list[str] = []
    manifest = json.loads((KIT_ROOT / "KIT_MANIFEST.json").read_text(encoding="utf-8"))
    for rel, digest in manifest["vendored_files_sha256"].items():
        actual = hashlib.sha256((KIT_ROOT / rel).read_bytes()).hexdigest()
        if actual != digest:
            problems.append(f"{rel} differs from the server's copy (edited?)")

    data = json.loads((KIT_ROOT / "examples" / "parity_vectors.json").read_text(encoding="utf-8"))
    if data["feature_schema_version"] != FEATURE_SCHEMA_VERSION or tuple(data["feature_names"]) != FEATURE_NAMES:
        problems.append("feature schema differs from the one the parity vectors were made with")
    mismatched = 0
    for case in data["cases"]:
        got = extract_features(case["url"]).vector
        diffs = [(n, e, g) for n, e, g in zip(FEATURE_NAMES, case["vector"], got, strict=True)
                 if not math.isclose(e, g, rel_tol=0, abs_tol=1e-12)]
        if diffs:
            mismatched += 1
            if mismatched <= 5:
                shown = ", ".join(f"{n}: server {e} kit {g}" for n, e, g in diffs[:4])
                problems.append(f"{case['url'][:80]} -> {shown}")
    if mismatched:
        problems.append(f"{mismatched} of {len(data['cases'])} URLs gave different feature values")

    try:
        import idna
        import tldextract
        versions = {"tldextract": tldextract.__version__, "idna": idna.__version__}
    except Exception:  # noqa: BLE001
        versions = {}
    expected = manifest.get("server_package_versions", {})
    for name, ver in versions.items():
        if expected.get(name) and expected[name] != ver:
            print(f"note: {name} {ver} is installed; the server uses {expected[name]}", file=sys.stderr)

    if problems:
        print("PARITY CHECK FAILED")
        for line in problems:
            print(" -", line)
        return 1
    print(f"Parity check passed: {len(data['cases'])} URLs, {len(FEATURE_NAMES)} features, schema {FEATURE_SCHEMA_VERSION}, "
          f"source files unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
