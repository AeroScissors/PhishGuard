from __future__ import annotations

import csv
from collections.abc import Iterable, Iterator
from pathlib import Path

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, URLParseError, extract_features


def iter_labelled_urls(path: Path) -> Iterator[tuple[str, int]]:
    """Reads a CSV with columns url,label (label 0 = benign, 1 = phishing)."""
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or not {"url", "label"} <= set(reader.fieldnames):
            raise ValueError("input CSV must have 'url' and 'label' columns")
        for row in reader:
            label = str(row["label"]).strip()
            if label not in ("0", "1"):
                raise ValueError(f"label must be 0 or 1, got {label!r}")
            yield row["url"], int(label)


def featurise(rows: Iterable[tuple[str, int]], out: Path) -> dict:
    """Writes label + the production feature vector for each URL. URLs are
    analysed as strings only; nothing is fetched."""
    written = skipped = 0
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["label", *FEATURE_NAMES])
        for url, label in rows:
            try:
                fs = extract_features(url)
            except URLParseError:
                skipped += 1
                continue
            w.writerow([label, *fs.vector])
            written += 1
    return {"feature_schema_version": FEATURE_SCHEMA_VERSION, "rows": written, "skipped_unparseable": skipped}
