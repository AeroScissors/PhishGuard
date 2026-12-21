"""Prepare PhishGuard features from local feed and Majestic Million snapshots."""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, URLParseError, parse_url
from phishguard_detection.features import extract_from_parsed
from phishguard_ti.providers import OpenPhishProvider, PhishTankProvider

from ml_training_kit.scripts._common import serving_form

_RANKED_DOMAIN = re.compile(r"[a-zA-Z0-9.-]+")


def snapshot(path: Path) -> dict:
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return {"file": path.name, "bytes": path.stat().st_size, "sha256": digest}


def phishing_rows(paths: dict[str, Path], writer) -> tuple[set[str], dict]:
    seen_urls = set()
    phishing_domains = set()
    report = {}
    # Give overlapping URLs to OpenPhish so its independently supplied rows can be counted.
    for source, path in paths.items():
        if source == "openphish":
            result = OpenPhishProvider().parse(path.read_bytes())
        else:
            content = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
            result = PhishTankProvider().parse(content)
        counts = Counter(accepted=0, duplicate=0, provider_skipped=result.skipped, unparseable=0)
        for url in result.urls:
            try:
                parsed = parse_url(serving_form(url))
            except URLParseError:
                counts["unparseable"] += 1
                continue
            if parsed.normalized in seen_urls:
                counts["duplicate"] += 1
                continue
            seen_urls.add(parsed.normalized)
            fs = extract_from_parsed(parsed)
            domain = fs.metadata["registrable_domain"]
            phishing_domains.add(domain)
            writer.writerow([1, domain, source, *fs.vector])
            counts["accepted"] += 1
        if not counts["accepted"]:
            raise ValueError(f"{source} snapshot supplied no usable, unique phishing URLs")
        report[source] = {**snapshot(path), **counts}
    return phishing_domains, report


def legitimate_rows(path: Path, max_rank: int, phishing_domains: set[str], writer) -> dict:
    seen_hosts = set()
    counts = Counter(accepted=0, duplicate=0, phishing_domain=0, invalid_domain=0)
    with path.open(encoding="utf-8-sig", newline="") as handle:
        rows = csv.DictReader(handle)
        if not rows.fieldnames or not {"GlobalRank", "Domain"} <= set(rows.fieldnames):
            raise ValueError("Expected the Majestic Million CSV with GlobalRank and Domain columns")
        for row in rows:
            rank = int(row["GlobalRank"])
            if rank < 1 or rank > max_rank:
                continue
            host = (row["Domain"] or "").strip()
            try:
                if not _RANKED_DOMAIN.fullmatch(host) or "." not in host:
                    raise URLParseError("Expected a DNS domain")
                parsed = parse_url(f"https://{host}/")
                if parsed.host_type != "domain":
                    raise URLParseError("Expected a DNS domain")
            except URLParseError:
                counts["invalid_domain"] += 1
                continue
            if parsed.host in seen_hosts:
                counts["duplicate"] += 1
                continue
            seen_hosts.add(parsed.host)
            fs = extract_from_parsed(parsed)
            domain = fs.metadata["registrable_domain"]
            if domain in phishing_domains:
                counts["phishing_domain"] += 1
                continue
            writer.writerow([0, domain, "majestic", *fs.vector])
            counts["accepted"] += 1
    if not counts["accepted"]:
        raise ValueError("Majestic snapshot supplied no usable domains within the requested ranks")
    return {**snapshot(path), **counts}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phishtank", required=True, type=Path, help="Verified online PhishTank CSV or CSV.gz")
    parser.add_argument("--openphish", type=Path, help="Authorized OpenPhish text snapshot, one URL per line")
    parser.add_argument("--majestic", required=True, type=Path, help="Majestic Million CSV")
    parser.add_argument("--max-rank", default=30_000, type=int)
    parser.add_argument("--output", required=True, type=Path, help="Feature CSV for the existing training kit")
    args = parser.parse_args()
    if args.max_rank < 1:
        parser.error("--max-rank must be positive")
    paths = {"openphish": args.openphish} if args.openphish else {}
    paths["phishtank"] = args.phishtank
    if args.output.resolve() in {p.resolve() for p in (*paths.values(), args.majestic)}:
        parser.error("--output must be separate from the input snapshots")
    handle = args.output.open("x", encoding="utf-8", newline="")
    try:
        with handle:
            writer = csv.writer(handle)
            writer.writerow(["label", "registrable_domain", "source", *FEATURE_NAMES])
            blocked_domains, sources = phishing_rows(paths, writer)
            sources["majestic"] = legitimate_rows(args.majestic, args.max_rank, blocked_domains, writer)
    except BaseException:
        args.output.unlink(missing_ok=True)
        raise
    print(json.dumps({"feature_schema": FEATURE_SCHEMA_VERSION, "max_rank": args.max_rank, "sources": sources}, indent=2))


if __name__ == "__main__":
    main()
