#!/usr/bin/env python3
"""Evaluate a registered PhishGuard model on independent URL lists.

The script reads URLs as text only. It never opens, resolves or fetches any
URL, so it is safe to run on lists of live phishing links.

Inputs are plain text files with one URL per line (blank lines and lines
starting with '#' are ignored). Each URL is parsed and featurised exactly as
the backend does for a link check (``parse_url`` then
``extract_from_parsed``), then scored by:

* the model in ``--model-dir`` (loaded through the same integrity-checked,
  trusted-types-only loader the backend uses), and
* the built-in heuristic engine, for comparison.

Reported numbers:

* ``label``: the model's own prediction at the manifest's decision_threshold.
* ``warned_by_url_shape``: the warned count split into host-only URLs
  (``https://site.example/``) and URLs with a path or query, because a model
  can learn that difference from its training data instead of phishing signs.
* ``warned``: the risk level the user would see with the default console
  thresholds (suspicious at 50, high at 80 for a model; 30 and 60 for the
  heuristic engine). A URL counts as warned when its level is suspicious or
  high.

URLs that cannot be parsed are counted and skipped. Duplicate URLs are
removed. ``--per-domain-cap`` keeps at most N URLs per registrable domain so a
few large sites or campaigns do not dominate the result.

Example::

    python scripts/evaluate_model.py --model-dir models/lr-baseline-v1 \
        --phishing phishing.txt --legitimate legitimate.txt \
        --sample 20000 --per-domain-cap 3 --out result.json
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

from phishguard_detection.features import extract_from_parsed
from phishguard_detection.providers import HeuristicDetectionProvider
from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider
from phishguard_detection.url_parsing import URLParseError, parse_url
from phishguard_detection.verdicts import Thresholds

MODEL_THRESHOLDS = Thresholds(suspicious=50, high=80)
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


def _shape(features) -> str:
    v = features.values
    return "with_path_or_query" if v["path_length"] > 1 or v["query_length"] > 0 else "host_only"


def score(provider, thresholds: Thresholds, rows: list) -> dict:
    label = Counter()
    warned = Counter()
    by_shape: dict[str, Counter] = defaultdict(Counter)
    for _, features in rows:
        result = provider.predict(features, thresholds)
        is_warned = result.risk_level.value in ("suspicious", "high")
        label[result.prediction] += 1
        warned["yes" if is_warned else "no"] += 1
        shape = by_shape[_shape(features)]
        shape["total"] += 1
        shape["warned"] += int(is_warned)
    return {"label_phishing": label["phishing"], "warned": warned["yes"], "total": len(rows),
            "warned_by_url_shape": {k: dict(c) for k, c in sorted(by_shape.items())}}


def metrics(tp: int, fn: int, fp: int, tn: int) -> dict:
    def div(a: float, b: float) -> float | None:
        return round(a / b, 6) if b else None

    precision = div(tp, tp + fp)
    recall = div(tp, tp + fn)
    f1 = div(2 * precision * recall, precision + recall) if precision and recall else None
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": precision, "recall": recall,
            "f1": f1, "false_positive_rate": div(fp, fp + tn)}


def summarise(phish: dict | None, legit: dict | None, key: str) -> dict:
    tp = phish[key] if phish else 0
    fn = phish["total"] - phish[key] if phish else 0
    fp = legit[key] if legit else 0
    tn = legit["total"] - legit[key] if legit else 0
    return metrics(tp, fn, fp, tn)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model-dir", required=True, type=Path)
    p.add_argument("--phishing", type=Path, help="text file of phishing URLs")
    p.add_argument("--legitimate", type=Path, help="text file of legitimate URLs")
    p.add_argument("--sample", type=int, default=None, help="random sample of at most N URLs per list")
    p.add_argument("--per-domain-cap", type=int, default=None)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out", type=Path)
    args = p.parse_args(argv)
    if not args.phishing and not args.legitimate:
        p.error("give --phishing, --legitimate or both")

    model = SklearnDetectionProvider.from_directory(args.model_dir)
    heuristic = HeuristicDetectionProvider()
    rng = random.Random(args.seed)
    report: dict = {"model": model.version, "explanation_method": model._explainer_kind,
                    "decision_threshold": model.manifest.decision_threshold,
                    "model_thresholds": vars(MODEL_THRESHOLDS), "heuristic_thresholds": vars(HEURISTIC_THRESHOLDS),
                    "sample": args.sample, "per_domain_cap": args.per_domain_cap, "seed": args.seed, "lists": {}}
    scored: dict[str, dict] = {}
    for name, path in (("phishing", args.phishing), ("legitimate", args.legitimate)):
        if path is None:
            continue
        urls = read_urls(path)
        rng.shuffle(urls)
        rows, unparseable = featurise(urls, args.per_domain_cap, args.sample)
        report["lists"][name] = {"file": path.name, "unique_urls": len(urls), "unparseable_skipped": unparseable,
                                 "evaluated": len(rows), "domains": len({d for d, _ in rows}),
                                 "https_share": round(sum(f.values["uses_https"] for _, f in rows) / max(1, len(rows)), 4)}
        scored[name] = {"model": score(model, MODEL_THRESHOLDS, rows),
                        "heuristic": score(heuristic, HEURISTIC_THRESHOLDS, rows)}
        report["lists"][name]["scores"] = scored[name]

    for engine in ("model", "heuristic"):
        phish = scored.get("phishing", {}).get(engine)
        legit = scored.get("legitimate", {}).get(engine)
        report[engine] = {"warned": summarise(phish, legit, "warned")}
        if engine == "model":
            report[engine]["label"] = summarise(phish, legit, "label_phishing")

    text = json.dumps(report, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
