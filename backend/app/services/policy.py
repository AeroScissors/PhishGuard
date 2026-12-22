"""Administrator allow/block lists and policy precedence.

Precedence (documented in docs/ARCHITECTURE.md and returned by the API):

1. Administrator block rule        -> block   (always wins, also over allow rules)
2. Threat-intelligence exact match -> threat_intel_action (default block),
   unless an allow rule matches and `allowlist_overrides_threat_intel` is on (the default)
3. Administrator allow rule        -> allow
4. Detection verdict (heuristic or trained model) -> action mapped by risk level

When both an allow rule and a block rule match, the block rule wins and the
conflict is reported in the verdict and in the console.
"""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from phishguard_detection.sanitize import sanitize_url, url_fingerprint
from phishguard_detection.url_parsing import ParsedURL, URLParseError, parse_url

from ..config import get_settings
from ..errors import APIError
from ..models import ListEntry, utcnow
from ..redis_client import get_redis

PRECEDENCE = [
    "admin_blocklist",
    "threat_intel",
    "admin_allowlist",
    "detection",
]
PRECEDENCE_TEXT = (
    "Administrator block rules win over everything, including conflicting allow rules. "
    "Threat-intelligence matches come next, then administrator allow rules, then the detection verdict."
)
MATCH_TYPES = ("exact_url", "exact_host", "host_and_subdomains")


@dataclass(frozen=True)
class RuleView:
    id: str
    list_type: str
    match_type: str
    value: str
    url_fingerprint: str | None
    reason: str
    expires_at: datetime | None

    def as_dict(self) -> dict:
        return {"id": self.id, "list_type": self.list_type, "match_type": self.match_type, "value": self.value,
                "reason": self.reason}


def normalise_rule_value(match_type: str, value: str) -> tuple[str, str | None]:
    """Return (display_value, fingerprint). Raises APIError on invalid input."""
    value = (value or "").strip()
    if not value or len(value) > 2048:
        raise APIError(422, "invalid_rule", "A value between 1 and 2048 characters is required.")
    if match_type not in MATCH_TYPES:
        raise APIError(422, "invalid_rule", f"match_type must be one of {', '.join(MATCH_TYPES)}.")
    try:
        if match_type == "exact_url":
            parsed = parse_url(value)
            return sanitize_url(parsed), url_fingerprint(parsed.normalized, get_settings().secret_bytes)
        host_input = value
        if "://" in host_input:
            host_input = parse_url(host_input).host
        if any(c in host_input for c in "/?#@ "):
            raise APIError(422, "invalid_rule", "Enter a host name only (for example login.example.com).")
        parsed = parse_url(f"http://{host_input.lstrip('*.')}/")
        return parsed.host, None
    except URLParseError as exc:
        raise APIError(422, "invalid_rule", f"The value is not a valid {'URL' if match_type == 'exact_url' else 'host name'}: {exc}") from exc


def _host_covered(rule_type: str, rule_host: str, host: str) -> bool:
    if rule_type == "exact_host":
        return host == rule_host
    if rule_type == "host_and_subdomains":
        return host == rule_host or host.endswith("." + rule_host)
    return False


class ListCache:
    """Per-process copy of the allow and block lists.

    The copy is refreshed whenever the ``lists`` generation changes. Rules with
    an expiry time are filtered at read time, so an expired rule stops applying
    immediately. Because an expiry changes the effective policy without any
    write, :meth:`expiry_marker` exposes the latest expiry that has passed, and
    :meth:`seconds_until_next_expiry` lets caches end no later than the next one.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._gen = -1
        self._rows: list[RuleView] = []  # includes expired, not deleted, rules

    def _load(self, db: Session) -> list[RuleView]:
        gen = get_redis().generation("lists")
        with self._lock:
            if gen == self._gen:
                return self._rows
        rows = db.execute(select(ListEntry).where(ListEntry.deleted_at.is_(None))).scalars().all()
        views = [RuleView(r.id, r.list_type, r.match_type, r.value, r.url_fingerprint, r.reason, r.expires_at) for r in rows]
        with self._lock:
            self._gen, self._rows = gen, views
        return views

    def rules(self, db: Session) -> list[RuleView]:
        now = utcnow()
        return [r for r in self._load(db) if r.expires_at is None or r.expires_at > now]

    def expiry_marker(self, db: Session) -> int:
        """Unix time of the most recent rule expiry that has already passed (0 if none)."""
        now = utcnow()
        passed = [r.expires_at for r in self._load(db) if r.expires_at is not None and r.expires_at <= now]
        return int(max(passed).timestamp()) if passed else 0

    def seconds_until_next_expiry(self, db: Session) -> int | None:
        now = utcnow()
        future = [r.expires_at for r in self._load(db) if r.expires_at is not None and r.expires_at > now]
        if not future:
            return None
        return max(1, math.ceil((min(future) - now).total_seconds()))

    def invalidate(self) -> None:
        get_redis().bump_generation("lists")
        get_redis().bump_generation("verdicts")
        with self._lock:
            self._gen = -1


def policy_version(db: Session) -> str:
    """Changes whenever any decision could change: list, settings, model or feed
    changes (the ``verdicts`` generation) and list rules expiring."""
    return f"{get_redis().generation('verdicts')}.{list_cache.expiry_marker(db)}"


list_cache = ListCache()


def match_rules(rules: list[RuleView], parsed: ParsedURL, fingerprint: str) -> tuple[list[RuleView], list[RuleView]]:
    allow, block = [], []
    for r in rules:
        if r.match_type == "exact_url":
            hit = r.url_fingerprint == fingerprint
        else:
            hit = _host_covered(r.match_type, r.value, parsed.host)
        if hit:
            (block if r.list_type == "block" else allow).append(r)
    return allow, block


def _overlaps(a: RuleView, b: RuleView) -> bool:
    """Whether some URL could match both rules."""
    if a.match_type == "exact_url" and b.match_type == "exact_url":
        return a.url_fingerprint == b.url_fingerprint
    if a.match_type == "exact_url" or b.match_type == "exact_url":
        url_rule, host_rule = (a, b) if a.match_type == "exact_url" else (b, a)
        try:
            host = parse_url(url_rule.value).host
        except URLParseError:
            return False
        return _host_covered(host_rule.match_type, host_rule.value, host)
    return (_host_covered(a.match_type, a.value, b.value) or _host_covered(b.match_type, b.value, a.value))


def find_conflicts(rules: list[RuleView]) -> list[dict]:
    allows = [r for r in rules if r.list_type == "allow"]
    blocks = [r for r in rules if r.list_type == "block"]
    out = []
    for a in allows:
        for b in blocks:
            if _overlaps(a, b):
                out.append({
                    "allow_rule": a.as_dict(),
                    "block_rule": b.as_dict(),
                    "resolution": "block rule wins",
                })
    return out
