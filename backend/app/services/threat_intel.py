from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from phishguard_detection import FEATURE_SCHEMA_VERSION, extract_features

from phishguard_detection.sanitize import sanitize_url, url_fingerprint
from phishguard_detection.url_parsing import URLParseError, parse_url
from phishguard_ti import FeedFetchError, FeedParseError, get_provider
from phishguard_ti.providers import PROVIDERS

from ..config import get_settings
from ..models import ThreatFeed, ThreatIndicator, utcnow
from ..redis_client import get_redis

log = logging.getLogger("phishguard.threat_intel")

DEFAULT_FEEDS = [
    {"id": "openphish", "provider": "openphish", "name": "OpenPhish Community", "url": "https://openphish.com/feed.txt",
     "interval_minutes": 360, "is_fixture": False},
    {"id": "phishtank", "provider": "phishtank", "name": "PhishTank verified online",
     "url": "https://data.phishtank.com/data/{app_key}/online-valid.json", "interval_minutes": 360, "is_fixture": False},
    {"id": "local-fixture", "provider": "fixture", "name": "Local test fixture (synthetic)", "url": "fixture://sample_feed.txt",
     "interval_minutes": 1440, "is_fixture": True},
]


def ensure_default_feeds(db: Session) -> None:
    for spec in DEFAULT_FEEDS:
        if db.get(ThreatFeed, spec["id"]) is None:
            provider = PROVIDERS[spec["provider"]]
            db.add(ThreatFeed(enabled=False, attribution=provider.attribution, **spec))
    db.flush()


def freshness(feed: ThreatFeed) -> str:
    if not feed.enabled:
        return "disabled"
    if feed.last_success_at is None:
        return "never_synced"
    age = utcnow() - feed.last_success_at
    if age <= timedelta(minutes=feed.interval_minutes * 2):
        return "fresh"
    return "stale"


def feed_as_dict(feed: ThreatFeed) -> dict:
    return {
        "id": feed.id,
        "provider": feed.provider,
        "name": feed.name,
        "url": feed.url,
        "enabled": feed.enabled,
        "interval_minutes": feed.interval_minutes,
        "attribution": feed.attribution,
        "is_fixture": feed.is_fixture,
        "last_attempt_at": feed.last_attempt_at,
        "last_success_at": feed.last_success_at,
        "last_error": feed.last_error,
        "entry_count": feed.entry_count,
        "freshness": freshness(feed),
        "requires_key": PROVIDERS[feed.provider].requires_key if feed.provider in PROVIDERS else False,
    }


def sync_feed(db: Session, feed: ThreatFeed, *, transport=None) -> dict:
    settings = get_settings()
    provider = get_provider(feed.provider)
    feed.last_attempt_at = utcnow()
    try:
        url = provider.build_url(feed.url, settings.phishtank_app_key)
        content = provider.fetch(url, max_bytes=settings.feed_max_bytes, transport=transport)
        result = provider.parse(content)
    except (FeedFetchError, FeedParseError) as exc:
        feed.last_error = str(exc)[:500]
        db.commit()
        log.warning("feed %s failed: %s", feed.id, exc)
        return {"ok": False, "error": feed.last_error}

    key = settings.secret_bytes
    incoming: dict[str, tuple[str, str, dict]] = {}
    invalid = result.skipped
    duplicates = 0
    for raw in result.urls:
        try:
            parsed = parse_url(raw)
        except URLParseError:
            invalid += 1
            continue
        fp = url_fingerprint(parsed.normalized, key)
        if fp in incoming:
            duplicates += 1
        else:
            incoming[fp] = (parsed.host, sanitize_url(parsed), extract_features(parsed.normalized).values)

    now = utcnow()
    existing = {
        row.url_fingerprint: row
        for row in db.execute(select(ThreatIndicator).where(ThreatIndicator.feed_id == feed.id)).scalars()
    }
    added = 0
    for fp, (host, sanitized, features) in incoming.items():
        row = existing.get(fp)
        if row is None:
            db.add(ThreatIndicator(feed_id=feed.id, url_fingerprint=fp, hostname=host, url_sanitized=sanitized,
                                   features=features, feature_schema_version=FEATURE_SCHEMA_VERSION,
                                   first_seen=now, last_seen=now, active=True))
            added += 1
        else:
            row.last_seen = now
            row.active = True
            row.features = features
            row.feature_schema_version = FEATURE_SCHEMA_VERSION
    removed = 0
    for fp, row in existing.items():
        if fp not in incoming and row.active:
            row.active = False
            removed += 1
    feed.last_success_at = now
    feed.last_error = ""
    feed.entry_count = len(incoming)
    db.commit()
    get_redis().bump_generation("verdicts")
    get_redis().bump_generation("dnr")
    return {"ok": True, "entries": len(incoming), "added": added, "deactivated": removed,
            "duplicates": duplicates, "invalid": invalid}


def due_feeds(db: Session) -> list[ThreatFeed]:
    now = utcnow()
    out = []
    for feed in db.execute(select(ThreatFeed).where(ThreatFeed.enabled.is_(True))).scalars():
        last = feed.last_attempt_at
        if last is None or now - last >= timedelta(minutes=feed.interval_minutes):
            out.append(feed)
    return out


def lookup(db: Session, fingerprint: str, hostname: str) -> dict:
    exact = db.execute(
        select(ThreatIndicator, ThreatFeed)
        .join(ThreatFeed, ThreatFeed.id == ThreatIndicator.feed_id)
        .where(ThreatIndicator.url_fingerprint == fingerprint, ThreatIndicator.active.is_(True), ThreatFeed.enabled.is_(True))
        .limit(5)
    ).all()
    host_hits = db.execute(
        select(ThreatIndicator, ThreatFeed)
        .join(ThreatFeed, ThreatFeed.id == ThreatIndicator.feed_id)
        .where(ThreatIndicator.hostname == hostname, ThreatIndicator.active.is_(True), ThreatFeed.enabled.is_(True))
        .limit(5)
    ).all()

    def view(ind: ThreatIndicator, feed: ThreatFeed, match_type: str) -> dict:
        return {"feed_id": feed.id, "feed_name": feed.name, "attribution": feed.attribution, "is_fixture": feed.is_fixture,
                "match_type": match_type, "first_seen": ind.first_seen.isoformat(), "last_seen": ind.last_seen.isoformat()}

    matches = [view(i, f, "exact_url") for i, f in exact]
    seen_feeds = {m["feed_id"] for m in matches}
    matches += [view(i, f, "hostname") for i, f in host_hits if f.id not in seen_feeds]
    return {"matched": bool(matches), "exact": bool(exact), "matches": matches}


def deactivate_feed_entries(db: Session, feed_id: str) -> None:
    db.execute(update(ThreatIndicator).where(ThreatIndicator.feed_id == feed_id).values(active=False))
