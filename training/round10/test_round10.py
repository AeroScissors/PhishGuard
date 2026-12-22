"""Checks of the Round 10 logic, without the network: python -m pytest training/round10"""
import datetime as dt
import email.message
import sys
import urllib.error
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).parent))
import collect10
import common10
import fit10

FROZEN = {"intercept": -1.0, "weights": [0.8, 1.0, 0.5, 0.0, 0.3], "warning_threshold": 0.5}
NOW = dt.datetime(2026, 12, 22, 12, tzinfo=common10.UTC)


def test_without_an_age_the_result_is_v1s():
    base = np.array([0.0, 0.2, common10.V1_WARN - 1e-6, common10.V1_WARN, 0.99, 1.0])
    none = np.full(len(base), np.nan)
    assert np.array_equal(common10.final_scores(FROZEN, base, none), base)
    assert common10.warns(FROZEN, base, none).tolist() == [False, False, False, True, True, True]


def test_older_domains_never_score_higher_and_v1_blocks_always_count():
    ages = np.array([0, 30, 31, 90, 91, 365, 366, 730, 731, 9000], dtype=float)
    s = common10.final_scores(FROZEN, np.full(len(ages), 0.4), ages)
    assert (np.diff(s) <= 0).all() and s[0] > s[-1]
    strict = {**FROZEN, "warning_threshold": 1.1}
    assert common10.warns(strict, np.array([common10.V1_HIGH, 0.5]), np.array([9000.0, 1.0])).tolist() == [True, False]


def test_fit_keeps_weights_non_negative_and_threshold_respects_the_cap():
    rng = np.random.default_rng(1)
    y = np.repeat([1, 0], 400)
    base = np.clip(np.where(y == 1, rng.beta(4, 2, 800), rng.beta(1, 6, 800)), 0.001, 0.98)
    age = np.where(y == 1, rng.integers(0, 200, 800), rng.integers(50, 5000, 800)).astype(float)
    age[::10] = np.nan
    k = ~np.isnan(age)
    frozen = fit10.fit(base[k], age[k], y[k])
    assert min(frozen["weights"]) >= 0
    v1_warned = np.zeros(800, bool)
    v1_warned[400:420] = True  # 20 false warnings, so at most 15 are allowed
    t, r = fit10.choose_threshold(frozen, base, age, y, v1_warned)
    assert r["fp"] <= 15 and r == fit10.rates(y, common10.warns({**frozen, "warning_threshold": t}, base, age))


@pytest.mark.parametrize("registered,shared,expected", [("2026-12-12T00:00:00Z", False, 10), ("2026-12-12", False, 10), ("2027-01-01T00:00:00Z", False, None),
                                                          ("2026-12-12T00:00:00Z", True, None), (None, False, None), ("not a date", False, None)])
def test_age_on_the_day_the_link_was_seen(tmp_path, registered, shared, expected):
    r = common10.Registry(tmp_path / "r.jsonl")
    r._save("a.com", "ok", registered)
    age = common10.Registry(tmp_path / "r.jsonl").age({"domain": "a.com", "shared": shared, "seen": NOW})  # read back from the file
    assert np.isnan(age) if expected is None else age == expected


def test_a_refused_lookup_waits_and_tries_again(tmp_path, monkeypatch):
    calls, waits = [], []

    def ask(self, base, domain):
        calls.append(domain)
        if len(calls) == 1:
            h = email.message.Message()
            h["Retry-After"] = "7"
            raise urllib.error.HTTPError("https://r", 429, "slow down", h, None)
        return "2026-01-01T00:00:00Z"
    monkeypatch.setattr(common10.Registry, "_ask", ask)
    monkeypatch.setattr(common10.time, "sleep", waits.append)
    r = common10.Registry(tmp_path / "r.jsonl")
    r._work([("https://r", "a.com"), ("https://r", "b.com")])
    assert calls == ["a.com", "a.com", "b.com"] and waits[0] == 7 and {x["status"] for x in r.known.values()} == {"ok"}


def test_a_registry_that_keeps_refusing_is_left_alone(tmp_path, monkeypatch):
    calls = []

    def ask(self, base, domain):
        calls.append(domain)
        h = email.message.Message()
        h["Retry-After"] = str(common10.Registry.BUDGET + 1)
        raise urllib.error.HTTPError("https://r", 429, "slow down", h, None)
    monkeypatch.setattr(common10.Registry, "_ask", ask)
    monkeypatch.setattr(common10.time, "sleep", lambda s: pytest.fail("it must not wait past the budget"))
    r = common10.Registry(tmp_path / "r.jsonl")
    r._work([("https://r", "a.com"), ("https://r", "b.com")])
    assert calls == ["a.com"] and [r.known[d]["status"] for d in ("a.com", "b.com")] == ["refused", "refused"]


def test_one_crawl_block_gives_only_a_few_sites(monkeypatch):
    blocks = iter(range(10_000))
    monkeypatch.setattr(common10, "crawl_block", lambda seed: [{"home": (f"https://site{i}-{b}.bar/", "20261210000000")} for b in [next(blocks)] for i in range(50)])
    stream = common10.crawl_sites("x", {"site0-0.bar"})
    got = [next(stream)["home"]["domain"] for _ in range(16 * common10.PER_BLOCK)]
    per_block = common10.collections.Counter(d.split("-")[1] for d in got)
    assert set(per_block.values()) == {common10.PER_BLOCK} and len(per_block) == 16 and "site0-0.bar" not in got


def test_a_site_counts_on_the_day_it_was_first_listed():
    rows = [("https://login.new-site.com/", NOW), ("https://new-site.com/", NOW + dt.timedelta(days=3)), ("https://1.2.3.4/", NOW), ("not a link", NOW)]
    got = collect10.first_listings(rows, "x")
    assert list(got) == ["new-site.com"] and got["new-site.com"]["seen"] == NOW
    full = list(collect10.with_features([*got.values(), {"domain": "x.com", "url": "http://["}]))
    assert len(full) == 1 and full[0]["home"] and full[0]["label"] == 1 and len(full[0]["vector"]) == 63


def test_the_test_part_cannot_be_collected_before_its_window_closes(tmp_path, monkeypatch):
    monkeypatch.setattr(collect10, "OUT", tmp_path)
    monkeypatch.setattr(collect10, "TEST_TO", dt.datetime.now(common10.UTC) + dt.timedelta(hours=1))
    monkeypatch.setattr(collect10, "cert_polska", lambda: pytest.fail("it must stop before downloading anything"))
    with pytest.raises(SystemExit, match="window closes"):
        collect10.test()
