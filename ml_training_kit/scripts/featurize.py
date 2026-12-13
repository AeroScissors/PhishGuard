#!/usr/bin/env python3
"""Turns a labelled URL file into PhishGuard feature vectors.

    python scripts/featurize.py input.csv features.csv --source kaggle

Input: a CSV with the columns url,label (label 1 = phishing, 0 = legitimate)
and, optionally, source. Output: a CSV with label, registrable_domain, source,
then the 35 features in schema order. registrable_domain and source are not
model features: the first keeps all URLs of one site on the same side of the
split, the second lets train_example.py report metrics per source. URLs are
analysed as text only; nothing is fetched.

URLs without a scheme ("example.com/login"): the browser extension always
sends a full http:// or https:// address, so a scheme-less row has no exact
serving form. --missing-scheme decides what happens to such rows:
  skip   (default) leave them out, and count them per label;
  http   prefix http://
  https  prefix https://
Guessing a scheme is risky when one class is mostly scheme-less and the other
is not (for example a corpus whose legitimate rows have no scheme and whose
phishing rows start with http://): the guess then becomes a label, through
uses_https and the length features. The summary printed at the end shows the
count per label so you can see whether that is the case.

By default each URL is first put in the form the browser extension sends to
the server (see _common.serving_form). Use --raw to skip that.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys

from _common import serving_form

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, URLParseError, extract_features

_HAS_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("--raw", action="store_true", help="use URLs exactly as given, not in the extension's form")
    p.add_argument("--missing-scheme", choices=["skip", "http", "https"], default="skip")
    p.add_argument("--source", default=None, help="source name for every row (default: the input's source column, "
                                                  "else the input file name)")
    args = p.parse_args(argv)

    written = skipped = bad_labels = 0
    no_scheme = {"0": 0, "1": 0}
    total = {"0": 0, "1": 0}
    default_source = args.source or args.input.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    with open(args.input, newline="", encoding="utf-8") as fin, open(args.output, "w", newline="", encoding="utf-8") as fout:
        reader = csv.DictReader(fin)
        if not reader.fieldnames or not {"url", "label"} <= set(reader.fieldnames):
            print("input CSV must have 'url' and 'label' columns", file=sys.stderr)
            return 2
        w = csv.writer(fout)
        w.writerow(["label", "registrable_domain", "source", *FEATURE_NAMES])
        for row in reader:
            label = str(row["label"]).strip()
            if label not in ("0", "1"):
                bad_labels += 1
                continue
            total[label] += 1
            raw_url = (row["url"] or "").strip()
            if not _HAS_SCHEME.match(raw_url):
                no_scheme[label] += 1
                if args.missing_scheme == "skip":
                    continue
                raw_url = f"{args.missing_scheme}://{raw_url}"
            url = raw_url if args.raw else serving_form(raw_url)
            try:
                fs = extract_features(url)
            except URLParseError:
                skipped += 1
                continue
            source = args.source or (row.get("source") or "").strip() or default_source
            w.writerow([label, fs.metadata["registrable_domain"], source, *fs.vector])
            written += 1
    share = {k: round(no_scheme[k] / total[k], 4) if total[k] else None for k in total}
    summary = {"feature_schema_version": FEATURE_SCHEMA_VERSION, "rows": written,
               "skipped_unparseable": skipped, "skipped_bad_label": bad_labels,
               "url_form": "raw" if args.raw else "as sent by the extension",
               "missing_scheme": {"policy": args.missing_scheme, "rows_by_label": no_scheme,
                                  "share_by_label": share}}
    if None not in share.values() and abs(share["0"] - share["1"]) > 0.2 and args.missing_scheme != "skip":
        summary["warning"] = ("one class is much more often scheme-less than the other; the guessed scheme can act "
                              "as a label. Consider --missing-scheme skip.")
    print(json.dumps(summary, indent=2))
    return 0 if written else 1


if __name__ == "__main__":
    raise SystemExit(main())
