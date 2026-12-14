"""Small pipeline acceptance subset; never requests any dataset URL."""
import csv
import hashlib
import io
import json
from pathlib import Path
import tempfile
import zipfile

from phishguard_detection import FEATURE_NAMES, extract_features
from phishguard_detection.url_parsing import parse_url, URLParseError

tmp = Path(tempfile.gettempdir())
archive = tmp / "phishguard-qa-phiusiil.zip"
counts = {0: 0, 1: 0}
groups = {}
seen = set()
output = tmp / "phishguard-qa-real-base.csv"
with zipfile.ZipFile(archive) as z, output.open("w", newline="", encoding="utf-8") as fh:
    name = next(n for n in z.namelist() if n.endswith(".csv"))
    writer = csv.writer(fh)
    writer.writerow(["label", "registrable_domain", "source", *FEATURE_NAMES])
    with z.open(name) as source:
        for row in csv.DictReader(io.TextIOWrapper(source, encoding="utf-8-sig")):
            label = 1 - int(row["label"])  # UCI: 1 legitimate, 0 phishing.
            if counts[label] >= 500:
                continue
            try:
                parsed = parse_url(row["URL"])
                features = extract_features(parsed.normalized)
            except URLParseError:
                continue
            group = features.metadata["registrable_domain"]
            if parsed.normalized in seen or groups.get(group, 0) >= 2:
                continue
            seen.add(parsed.normalized)
            groups[group] = groups.get(group, 0) + 1
            counts[label] += 1
            writer.writerow([label, group, "UCI_PhiUSIIL_CC_BY_4", *features.vector])
            if min(counts.values()) >= 500:
                break
metadata = {
    "source": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
    "attribution": "Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website), UCI. DOI 10.1016/j.cose.2023.103545",
    "license": "CC BY 4.0", "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
    "feature_csv_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
    "label_counts": counts, "domains": len(groups), "per_domain_cap": 2,
    "selection": "First eligible 500 rows per label, deduplicated normalized URL; 1-label inversion; URL text only",
    "purpose": "Small retraining pipeline acceptance only; overlaps shipped training source, no independent quality claim",
    "raw_url_visits": 0,
}
(Path(__file__).parent / "test-results/retraining-data-provenance.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
print(json.dumps(metadata, indent=2))
