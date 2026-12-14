import httpx
from sqlalchemy import select

from app.models import ThreatFeed, ThreatIndicator
from app.services.threat_intel import sync_feed
from app.services.dataset_export import build_rows
from app.services.retraining import LabelledRows, collect_console_rows
from phishguard_detection import FEATURE_SCHEMA_VERSION, extract_features


def test_feed_training_uses_original_features_without_storing_raw_url(db):
    raw = "https://wallet-review.example.test/verify?token=12345678901234567890&url=https%3A%2F%2Fother.test"
    feed = ThreatFeed(id="parity", provider="openphish", name="Controlled fixture", enabled=True,
                      is_fixture=False, url="https://feed.example.com/list")
    db.add(feed)
    db.commit()
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=raw.encode()))
    assert sync_feed(db, feed, transport=transport)["ok"]
    ind = db.execute(select(ThreatIndicator).where(ThreatIndicator.feed_id == feed.id)).scalar_one()
    expected = extract_features(raw)
    assert getattr(ind, "feature_schema_version", None) == FEATURE_SCHEMA_VERSION
    assert getattr(ind, "features", None) == expected.values
    assert "12345678901234567890" not in ind.url_sanitized
    exported, skipped = build_rows(db, False, True)
    assert exported[0][3:] == expected.vector
    rows = LabelledRows()
    collect_console_rows(db, rows, include_feedback=False, include_feeds=True)
    assert rows.vectors == [expected.vector]
    # Legacy indicators cannot safely reconstruct their original features.
    ind.features = None
    db.commit()
    assert build_rows(db, False, True)[0] == []
