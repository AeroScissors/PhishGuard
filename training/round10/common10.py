"""Round 10 shared code: paths, the age-aware second stage, registry (RDAP) lookups and the two public sources.
No listed site is ever opened: only the lists, Common Crawl's index and the domain registries are contacted."""
import collections
import concurrent.futures as cf
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import random
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import certifi
import numpy as np
import xgboost as xgb

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "detection"), str(ROOT / "threat_intelligence"), str(ROOT / "ml_training_kit" / "scripts")]
from _common import serving_form  # noqa: E402
from phishguard_detection import extract_features  # noqa: E402
from phishguard_detection.features import _EXTRACTOR  # noqa: E402

SMOKE = os.environ.get("PG_SMOKE") == "1"  # a few sites per part, into data/round10-smoke; never a result
OUT = ROOT / "data" / ("round10-smoke" if SMOKE else "round10")
FROZEN = OUT / "frozen10.json" if SMOKE else Path(__file__).with_name("frozen10.json")
V1 = ROOT / "models" / "xgb-multisource-v1"
V1_MANIFEST = json.loads((V1 / "manifest.json").read_text(encoding="utf-8"))
V1_WARN, V1_HIGH = (V1_MANIFEST["recommended_thresholds"][k] for k in ("suspicious", "high"))
BANDS = (30, 90, 365, 730)  # days; each band's weight is at least 0, so an older domain never scores higher
UTC = dt.timezone.utc


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# --- the model -----------------------------------------------------------------------------------------------------------------
def v1_scores(vectors):
    b = xgb.Booster()
    b.load_model(str(V1 / V1_MANIFEST["artifact_file"]))
    return b.predict(xgb.DMatrix(np.asarray(vectors, dtype=float), feature_names=list(V1_MANIFEST["feature_names"]))).astype(float)


def design(base, age):
    p = np.clip(base, 1e-6, 1 - 1e-6)
    return np.column_stack([np.log(p / (1 - p))] + [(age <= b).astype(float) for b in BANDS])


def final_scores(frozen, base, age):
    """The second stage's score where an age is known, v1's own score everywhere else (no age found, or the setting is off)."""
    out, known = base.copy(), ~np.isnan(age)
    out[known] = 1 / (1 + np.exp(-(frozen["intercept"] + design(base[known], age[known]) @ np.array(frozen["weights"]))))
    return out


def warns(frozen, base, age):
    """Warned or blocked. Blocking stays v1's decision alone, so v1's high-risk links always count."""
    known = ~np.isnan(age)
    return np.where(known, final_scores(frozen, base, age) >= frozen["warning_threshold"], base >= V1_WARN) | (base >= V1_HIGH)


# --- links ---------------------------------------------------------------------------------------------------------------------
def host_of(url):
    try:
        return (urllib.parse.urlsplit(url if "//" in url else "//" + url).hostname or "").rstrip(".")
    except ValueError:
        return ""


def domain_of(url):
    """The registrable domain only: far cheaper than link(), for going through whole lists."""
    return _EXTRACTOR(host_of(url)).top_domain_under_public_suffix


def link(url):
    """The link as the extension sends it, with its features; None if it cannot be parsed or has no registrable domain."""
    try:
        served = serving_form(url)
        f = extract_features(served)
    except Exception:  # noqa: BLE001 - unusable lines in public lists are skipped
        return None
    m = f.metadata
    if m["host_type"] != "domain" or not m["public_suffix"] or not m["registrable_domain"]:
        return None
    return {"url": served, "domain": m["registrable_domain"], "home": f.parsed.path in ("", "/") and not f.parsed.query,
            "shared": bool(f.values["on_shared_hosting_platform"]), "vector": list(map(float, f.vector))}


# --- network -------------------------------------------------------------------------------------------------------------------
TLS = ssl.create_default_context(cafile=certifi.where())  # Windows' own store cannot verify the .pl registry


def fetch(url, headers=None, timeout=30):
    if not url.startswith("https://"):
        raise ValueError(f"not https: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "url-research/1.0", **(headers or {})})  # noqa: S310 - https only, checked above
    with urllib.request.urlopen(req, timeout=timeout, context=TLS) as r:  # noqa: S310
        return r.read()


def cert_polska():
    """[(domain, listed at)], oldest first: CERT Polska's Warning List (last 6 months) without entries it has withdrawn."""
    raw = fetch("https://hole.cert.pl/domains/v2/domains.json", timeout=120)
    rows = [(x["DomainAddress"].strip().lower(), dt.datetime.fromisoformat(x["InsertDate"])) for x in json.loads(raw) if not x["DeleteDate"]]
    return sorted(rows, key=lambda r: (r[1], r[0])), hashlib.sha256(raw).hexdigest()


def phishtank():
    """[(url, verified at)]: PhishTank's verified online list, from the endpoint and user agent Day 1 used."""
    raw = fetch("https://data.phishtank.com/data/online-valid.csv.gz", {"User-Agent": "phishtank/PhishGuard"}, 120)
    rows = csv.DictReader(io.StringIO(gzip.decompress(raw).decode("utf-8", "replace")))
    return [(r["url"], dt.datetime.fromisoformat(r["verification_time"])) for r in rows if r["verified"] == "yes"], hashlib.sha256(raw).hexdigest()


PER_BLOCK = 8
CC = "https://data.commoncrawl.org/cc-index/collections/CC-MAIN-2026-51/indexes/"


def crawl_block(seed):
    """One random block (3,000 pages in address order) of the December 2026 crawl: {domain: {"home"|"deep": (url, crawled at)}}."""
    rng = random.Random(seed)
    for attempt in range(5):
        try:
            start = rng.randrange(0, 112_500_000)
            lines = fetch(CC + "cluster.idx", {"Range": f"bytes={start}-{start + 8000}"}).split(b"\n")
            _, part, offset, length = lines[1].decode().split("\t")[:4]
            block = gzip.decompress(fetch(CC + part, {"Range": f"bytes={offset}-{int(offset) + int(length) - 1}"}, 60)).decode("utf-8", "replace")
            break
        except (OSError, ValueError, EOFError):
            if attempt == 4:
                raise
            time.sleep(3 * (attempt + 1))
    found = collections.defaultdict(lambda: {"home": [], "deep": []})
    for line in block.splitlines():
        _, stamp, meta = line.split(" ", 2)
        j = json.loads(meta)
        if j.get("status") == "200" and j.get("mime") == "text/html" and "/warc/" in j.get("filename", ""):
            u = urllib.parse.urlsplit(j["url"])
            found[(u.hostname or "")]["home" if u.path in ("", "/") and not u.query else "deep"].append((j["url"], stamp))
    # one home page and one other page per host, both picked at random; hosts in random order
    sites = [{k: rng.choice(v) for k, v in pages.items() if v} for _, pages in sorted(found.items())]
    rng.shuffle(sites)
    return sites


def crawl_sites(seed, excluded):
    """Endless stream of {"home"|"deep": link} per new domain, from random blocks, 4 at a time. A block holds neighbours in address
    order (one can be all .bar), so at most PER_BLOCK sites come from each."""
    seen = set()
    for batch in range(10_000):
        with cf.ThreadPoolExecutor(4) as ex:
            blocks = list(ex.map(crawl_block, [f"{seed}-{batch}-{i}" for i in range(16)]))
        taken = collections.Counter()
        for block, pages in ((i, p) for i, b in enumerate(blocks) for p in b):
            domain, got = domain_of(next(iter(pages.values()))[0]), {}
            if not domain or domain in excluded or domain in seen or taken[block] >= PER_BLOCK:
                continue
            for kind, (url, stamp) in pages.items():
                r = link(url)
                if r and r["domain"] == domain:
                    got[kind] = {**r, "source": "common_crawl", "label": 0, "seen": dt.datetime.strptime(stamp, "%Y%m%d%H%M%S").replace(tzinfo=UTC)}
            if got:
                seen.add(domain)
                taken[block] += 1
                yield got


# --- registration dates ----------------------------------------------------------------------------------------------------------
class Registry:
    """Registration dates from the public registries (RDAP), kept in a file so an interrupted run continues. Only the domain name is
    sent, at most one request a second per registry. A registry that refuses gets the wait it asks for and a slower pace; what is
    left when its time budget ends counts as no age found."""
    BUDGET = 60 if SMOKE else 2 * 3600  # seconds per registry

    def __init__(self, path):
        self.path, self.lock = Path(path), threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lines = self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        self.known = {r["domain"]: r for r in map(json.loads, lines)}

    def _save(self, domain, status, registered=None):
        rec = {"domain": domain, "status": status, "registered": registered, "asked": dt.datetime.now(UTC).isoformat(timespec="seconds")}
        with self.lock, open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
            self.known[domain] = rec

    def _ask(self, base, domain):
        events = json.loads(fetch(f"{base.rstrip('/')}/domain/{domain}", {"Accept": "application/rdap+json"}, 15)).get("events", [])
        return next((e["eventDate"] for e in events if e.get("eventAction") == "registration" and e.get("eventDate")), None)

    def _work(self, jobs):
        pace, unreachable, end = 1.0, 0, time.monotonic() + self.BUDGET
        for base, domain in jobs:
            status, registered = "refused" if time.monotonic() >= end else "unreachable", None
            for attempt in range(5):
                if time.monotonic() >= end:
                    break
                if unreachable >= 8:  # this registry does not answer at all: do not keep knocking
                    break
                began, wait = time.monotonic(), 0
                try:
                    registered = self._ask(base, domain)
                    status, unreachable = ("ok" if registered else "no_date"), 0
                except urllib.error.HTTPError as e:
                    unreachable = 0
                    status = "refused" if e.code == 429 else f"http_{e.code}"
                    if e.code == 429:
                        after = e.headers.get("Retry-After", "")
                        wait = int(after) if after.isdigit() else 60
                        pace = max(pace * 1.5, wait / 10)
                        if time.monotonic() + wait >= end:  # the wait does not fit: stop asking this registry
                            end = 0
                            break
                except (OSError, ValueError, AttributeError, TypeError):
                    status, unreachable = "unreachable", unreachable + 1
                time.sleep(max(wait, pace - (time.monotonic() - began), 0))
                if status not in ("unreachable", "refused") or (status == "unreachable" and attempt >= 1):
                    break
            self._save(domain, status, registered)

    def look_up(self, domains):
        todo = [d for d in dict.fromkeys(domains) if d not in self.known]
        if not todo:
            return
        servers = {tld: s[1][0] for s in json.loads(fetch("https://data.iana.org/rdap/dns.json"))["services"] for tld in s[0] if s[1][0].startswith("https://")}
        jobs = collections.defaultdict(list)
        for d in todo:
            base = servers.get(d.encode("idna").decode().rsplit(".", 1)[-1]) if d.isascii() else None
            if base:
                jobs[urllib.parse.urlsplit(base).hostname].append((base, d))
            else:
                self._save(d, "no_service")
        for queue in jobs.values():
            random.Random(10).shuffle(queue)  # so whatever a budget leaves out is random
        print(f"looking up {len(todo)} domains at {len(jobs)} registries; the longest queue has {max(map(len, jobs.values()), default=0)}", flush=True)
        with cf.ThreadPoolExecutor(max(len(jobs), 1)) as ex:
            list(ex.map(self._work, jobs.values()))

    def age(self, row):
        """Whole days from registration to the day the link was listed or crawled; NaN if unknown, on shared hosting, or registered later."""
        rec = self.known.get(row["domain"])
        if row["shared"] or not rec or not rec["registered"]:
            return float("nan")
        try:
            reg = dt.datetime.fromisoformat(rec["registered"].replace("Z", "+00:00"))
        except ValueError:
            return float("nan")
        days = (row["seen"] - (reg if reg.tzinfo else reg.replace(tzinfo=UTC))).days
        return float(days) if days >= 0 else float("nan")
