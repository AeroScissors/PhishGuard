#!/usr/bin/env python3
"""Evaluate a PhishGuard model on independent URL lists.

The script reads URLs as text only. It never opens, resolves or fetches any
URL, so it is safe to run on lists of live phishing links.

Inputs are plain text files with one URL per line (blank lines and lines
starting with '#' are ignored). Give each list as ``NAME=PATH`` (or just
``PATH``, named after the file). ``--phishing`` and ``--legitimate`` can each
be repeated, so every source is reported on its own as well as combined.

Each URL is parsed and featurised exactly as the backend does for a link check
(``parse_url`` then ``extract_from_parsed``), then scored by:

* the model in ``--model-dir``, loaded through the same integrity-checked
  loader the backend uses (skops with trusted types only, PhishGuard tree
  JSON or XGBoost JSON, with the manifest's verification samples recomputed);
* the built-in heuristic engine, for comparison.

For every threshold the report gives precision, recall, F1 and false positive
rate, overall, per list and per URL shape. Thresholds evaluated:

* ``console_suspicious`` 0.5 and ``console_high`` 0.8: the console's default
  model thresholds (a link is warned at "suspicious" or above);
* ``decision``: the manifest's decision_threshold (the model's own label);
* ``recommended_suspicious`` / ``recommended_high``: the manifest's
  recommended thresholds, when it has them;
* any extra values from ``--thresholds``.

URL shape: ``host_only`` (no path beyond "/" and no query) or ``deep``.
Legitimate deep links are reported separately because a model trained on
home pages as the legitimate class can learn "has a path" instead of phishing
signs. The heuristic engine is scored at its console thresholds (30 / 60).

URLs that cannot be parsed are counted and skipped. Duplicate URLs are
removed. ``--per-domain-cap`` keeps at most N URLs per registrable domain so a
few large sites or campaigns do not dominate the result.

Example::

    python scripts/evaluate_model.py --model-dir models/lr-baseline-v1 \
        --phishing phishing-db=phishing.txt \
        --legitimate curated=legitimate.txt --legitimate deep=deep-links.txt \
        --sample 20000 --per-domain-cap 3 --out result.json
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

from phishguard_detection.features import extract_from_parsed
from phishguard_detection.providers import HeuristicDetectionProvider
from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider
from phishguard_detection.url_parsing import URLParseError, parse_url
from phishguard_detection.verdicts import Thresholds

HEURISTIC_THRESHOLDS = Thresholds(suspicious=30, high=60)


def read_urls(path: Path) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            url = line.strip()
            if not url or url.startswith("#") or url in seen:
                continue
            seen.add(url)
            out.append(url)
    return out


def featurise(urls: list[str], per_domain_cap: int | None, limit: int | None) -> tuple[list, int]:
    per_domain: dict[str, int] = defaultdict(int)
    rows = []
    unparseable = 0
    for url in urls:
        if limit is not None and len(rows) >= limit:
            break
        try:
            parsed = parse_url(url)
        except (URLParseError, ValueError):
            unparseable += 1
            continue
        features = extract_from_parsed(parsed)
        domain = features.metadata.get("registrable_domain") or parsed.host
        if per_domain_cap is not None:
            if per_domain[domain] >= per_domain_cap:
                continue
            per_domain[domain] += 1
        rows.append((domain, features))
    return rows, unparseable


def url_shape(features) -> str:
    v = features.values
    return "deep" if v["path_length"] > 1 or v["query_length"] > 0 else "host_only"


def metrics(tp: int, fn: int, fp: int, tn: int) -> dict:
    def div(a: float, b: float) -> float | None:
        return round(a / b, 6) if b else None

    precision = div(tp, tp + fp)
    recall = div(tp, tp + fn)
    f1 = div(2 * precision * recall, precision + recall) if precision and recall else None
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": precision, "recall": recall,
            "f1": f1, "false_positive_rate": div(fp, fp + tn)}


def confusion(records, flagged) -> dict:
    tp = fn = fp = tn = 0
    for rec in records:
        hit = flagged(rec)
        if rec["label"]:
            tp, fn = tp + hit, fn + (not hit)
        else:
            fp, tn = fp + hit, tn + (not hit)
    return metrics(tp, fn, fp, tn)


def breakdown(records, flagged) -> dict:
    out = {"all": confusion(records, flagged)}
    for key in ("list", "shape"):
        for value in sorted({r[key] for r in records}):
            out[f"{key}:{value}"] = confusion([r for r in records if r[key] == value], flagged)
    for name, shape in (("legitimate_deep_links", "deep"), ("legitimate_host_only", "host_only")):
        part = [r for r in records if not r["label"] and r["shape"] == shape]
        warned = sum(1 for r in part if flagged(r))
        out[name] = {"rows": len(part), "warned": warned,
                     "false_positive_rate": round(warned / len(part), 6) if part else None}
    return out


def _named(value: str) -> tuple[str, Path]:
    if "=" in value:
        name, path = value.split("=", 1)
        return name.strip(), Path(path)
    return Path(value).stem, Path(value)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model-dir", required=True, type=Path)
    p.add_argument("--phishing", action="append", default=[], help="NAME=PATH of phishing URLs (repeatable)")
    p.add_argument("--legitimate", action="append", default=[], help="NAME=PATH of legitimate URLs (repeatable)")
    p.add_argument("--sample", type=int, default=None, help="random sample of at most N URLs per list")
    p.add_argument("--per-domain-cap", type=int, default=None)
    p.add_argument("--thresholds", default="", help="extra probability thresholds, comma separated")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out", type=Path)
    args = p.parse_args(argv)
    if not args.phishing and not args.legitimate:
        p.error("give --phishing, --legitimate or both")

    model = SklearnDetectionProvider.from_directory(args.model_dir)
    manifest = model.manifest
    heuristic = HeuristicDetectionProvider()
    thresholds = {"console_suspicious": 0.5, "console_high": 0.8, "decision": manifest.decision_threshold}
    rec = manifest.recommended_thresholds
    if rec:
        thresholds["recommended_suspicious"] = rec["suspicious"]
        thresholds["recommended_high"] = rec["high"]
    for t in filter(None, (x.strip() for x in args.thresholds.split(","))):
        thresholds[f"extra_{t}"] = float(t)

    rng = random.Random(args.seed)
    report: dict = {"model": model.version, "artifact_format": manifest.artifact_format,
                    "explanation_method": model._explainer_kind, "thresholds": thresholds,
                    "recommended_thresholds": rec, "heuristic_thresholds": vars(HEURISTIC_THRESHOLDS),
                    "sample": args.sample, "per_domain_cap": args.per_domain_cap, "seed": args.seed, "lists": {}}
    records: list[dict] = []
    for label, entries in ((1, args.phishing), (0, args.legitimate)):
        for entry in entries:
            name, path = _named(entry)
            if name in report["lists"]:
                p.error(f"list name {name!r} is used twice")
            urls = read_urls(path)
            rng.shuffle(urls)
            rows, unparseable = featurise(urls, args.per_domain_cap, args.sample)
            shapes: dict[str, int] = defaultdict(int)
            for _, features in rows:
                shape = url_shape(features)
                shapes[shape] += 1
                h = heuristic.predict(features, HEURISTIC_THRESHOLDS)
                records.append({"list": name, "label": label, "shape": shape,
                                "p": model.probability(model.vector_for(features)),
                                "heuristic_warned": h.risk_level.value in ("suspicious", "high")})
            report["lists"][name] = {
                "file": path.name, "label": "phishing" if label else "legitimate", "unique_urls": len(urls),
                "unparseable_skipped": unparseable, "evaluated": len(rows), "domains": len({d for d, _ in rows}),
                "by_shape": dict(shapes),
                "https_share": round(sum(f.values["uses_https"] for _, f in rows) / max(1, len(rows)), 4)}

    report["model_at"] = {name: {"threshold": t, **breakdown(records, lambda r, t=t: r["p"] >= t)}
                          for name, t in thresholds.items()}
    report["heuristic"] = breakdown(records, lambda r: r["heuristic_warned"])

    text = json.dumps(report, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
