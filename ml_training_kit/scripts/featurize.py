#!/usr/bin/env python3
"""Turns a labelled URL file into PhishGuard feature vectors.

    python scripts/featurize.py input.csv features.csv

Input: a CSV with the columns url,label (label 1 = phishing, 0 = legitimate).
Output: a CSV with label, registrable_domain, then the 35 features in schema
order. registrable_domain is not a model feature: it is there so that the
training script can keep all URLs of one site on the same side of the
train/test split. URLs are analysed as text only; nothing is fetched.

By default each URL is first put in the form the browser extension sends to
the server (see _common.serving_form). Use --raw to skip that.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys

from _common import serving_form

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, URLParseError, extract_features


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("--raw", action="store_true", help="use URLs exactly as given, not in the extension's form")
    args = p.parse_args(argv)

    written = skipped = 0
    bad_labels = 0
    with open(args.input, newline="", encoding="utf-8") as fin, open(args.output, "w", newline="", encoding="utf-8") as fout:
        reader = csv.DictReader(fin)
        if not reader.fieldnames or not {"url", "label"} <= set(reader.fieldnames):
            print("input CSV must have 'url' and 'label' columns", file=sys.stderr)
            return 2
        w = csv.writer(fout)
        w.writerow(["label", "registrable_domain", *FEATURE_NAMES])
        for row in reader:
            label = str(row["label"]).strip()
            if label not in ("0", "1"):
                bad_labels += 1
                continue
            url = row["url"] if args.raw else serving_form(row["url"])
            try:
                fs = extract_features(url)
            except URLParseError:
                skipped += 1
                continue
            w.writerow([label, fs.metadata["registrable_domain"], *fs.vector])
            written += 1
    print(json.dumps({"feature_schema_version": FEATURE_SCHEMA_VERSION, "rows": written,
                      "skipped_unparseable": skipped, "skipped_bad_label": bad_labels,
                      "url_form": "raw" if args.raw else "as sent by the extension"}, indent=2))
    return 0 if written else 1


if __name__ == "__main__":
    raise SystemExit(main())
