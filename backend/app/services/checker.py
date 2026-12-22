"""The URL check pipeline: parse -> cache -> lists -> threat intel -> detection -> policy action."""

from __future__ import annotations

import time

from sqlalchemy.orm import Session

from phishguard_detection.features import extract_from_parsed
from phishguard_detection.providers import HeuristicDetectionProvider
from phishguard_detection.sanitize import sanitize_url, url_fingerprint
from phishguard_detection.url_parsing import URLParseError, UnsupportedSchemeError, parse_url
from phishguard_detection.verdicts import Thresholds

from ..config import get_settings
from ..models import Device, Verdict
from ..redis_client import get_redis
from .model_registry import provider_manager
from .policy import PRECEDENCE_TEXT, list_cache, match_rules, policy_version
from .settings_service import ENFORCEMENT_LABELS, RuntimeSettings, get_runtime_settings
from .threat_intel import lookup

RISK_ORDER = {"low": 0, "suspicious": 1, "high": 2, "unknown": 1}
MODE_LABELS = {
    "heuristic": "Heuristic rules (not a trained model)",
    "trained_model": "Trained machine-learning model",
    "test_mock": "TEST MOCK (not a real detection)",
}
MONITOR_LABEL = "Heuristic rules (a trained model is running in monitoring mode)"
_HEURISTIC = HeuristicDetectionProvider()
SHADOW_EXPLANATIONS = 8


def _thresholds(rs: RuntimeSettings, mode: str) -> Thresholds:
    t = rs.model_thresholds if mode == "trained_model" else rs.heuristic_thresholds
    return Thresholds(suspicious=t.suspicious, high=t.high)


def _reasons(explanations: list[dict], limit: int = 5) -> list[str]:
    return [e["explanation"] for e in explanations if e.get("contribution", 0) > 0][:limit]


def evaluate(db: Session, raw_url: str) -> dict:
    """Compute a decision for a URL without persisting anything."""
    rs = get_runtime_settings(db)
    settings = get_settings()
    try:
        parsed = parse_url(raw_url)
    except UnsupportedSchemeError as exc:
        return _unknown_decision(rs, "unsupported_scheme", f"This type of link cannot be checked ({exc}).")
    except URLParseError as exc:
        return _unknown_decision(rs, "unparseable", f"The link could not be read ({exc}).")

    fingerprint = url_fingerprint(parsed.normalized, settings.secret_bytes)
    redis = get_redis()
    cache_key = f"pg:verdict:{redis.generation('verdicts')}:{fingerprint}"
    cached = redis.get_json(cache_key)
    if cached is not None:
        cached["cache"] = {"hit": True, "ttl_seconds": rs.cache_ttl_seconds}
        return cached

    features = extract_from_parsed(parsed)
    provider = provider_manager.current(db)
    mode = provider.mode.value
    # The enforcement mode only applies to a real trained model, never to the
    # heuristics or the test mock.
    enforcement = rs.model_enforcement if mode == "trained_model" else None
    result = provider.predict(features, _thresholds(rs, mode))
    shadow = None
    if enforcement == "monitor":
        shadow = _shadow(result, rs)
        mode = "heuristic"
        result = _HEURISTIC.predict(features, _thresholds(rs, mode))
    elif enforcement:
        # Turning a model on never hides a link the rules rate High. Their weaker signals are
        # left to the model: they flag about 1% of legitimate pages and few extra phishing links.
        by_rules = _HEURISTIC.predict(features, _thresholds(rs, "heuristic"))
        if by_rules.risk_level.value == "high" and result.risk_level.value != "high":
            mode, result = "heuristic", by_rules

    rules = list_cache.rules(db)
    # A cached decision must not outlive a temporary allow or block rule.
    ttl = rs.cache_ttl_seconds
    next_expiry = list_cache.seconds_until_next_expiry(db)
    if next_expiry is not None:
        ttl = min(ttl, next_expiry)
    allow_hits, block_hits = match_rules(rules, parsed, fingerprint)
    ti = lookup(db, fingerprint, parsed.host)

    risk_level = result.risk_level.value
    explanations = list(result.explanations)
    summary = result.summary
    conflicts = []
    if allow_hits and block_hits:
        conflicts = [{"allow_rule": a.as_dict(), "block_rule": b.as_dict(), "resolution": "block rule wins"}
                     for a in allow_hits for b in block_hits]

    if ti["matched"] and not ti["exact"] and not features.values["is_trusted_brand_domain"]:
        explanations.insert(0, {"feature": "threat_intel_hostname", "value": parsed.host, "contribution": 0,
                                "explanation": "Other links on this website appear in a phishing threat feed."})
        if RISK_ORDER[risk_level] < RISK_ORDER["suspicious"]:
            risk_level = "suspicious"
            summary = "Other links on this website have been reported as phishing. Check it carefully."

    if block_hits:
        source, action = "admin_blocklist", "block"
        summary = "Your administrator has blocked this website."
    elif ti["exact"] and not (allow_hits and rs.allowlist_overrides_threat_intel):
        source, action = "threat_intel", rs.threat_intel_action
        risk_level = "high"
        summary = "This link appears in a phishing threat-intelligence feed."
    elif allow_hits:
        source, action = "admin_allowlist", "allow"
        summary = "Your administrator has allowed this website."
    else:
        source = mode
        action = getattr(rs.actions, risk_level)
    action_capped = False
    if source in ("trained_model", "heuristic") and enforcement == "warn_only" and action == "block":
        # Warnings-only mode: only a block rule or a threat feed can block.
        action, action_capped = "warn", True

    decision = {
        "url": sanitize_url(parsed),
        "hostname": parsed.host,
        "hostname_unicode": features.metadata["hostname_unicode"],
        "registrable_domain": features.metadata["registrable_domain"],
        "risk_level": risk_level,
        "action": action,
        "allow_continue": action == "warn" or (action == "block" and rs.allow_continue_on_block and source not in ("admin_blocklist",)),
        "decision_source": source,
        "summary": summary,
        "reasons": _reasons(explanations) if source in ("heuristic", "trained_model", "test_mock") or ti["matched"] else [summary],
        "detection": {
            "mode": mode,
            "label": MONITOR_LABEL if enforcement == "monitor" else MODE_LABELS[mode],
            "provider_version": result.model_version,
            "prediction": result.prediction,
            "risk_score": result.risk_score,
            "score_type": result.score_type.value,
            "explanation_method": result.explanation_method,
            "explanations": explanations,
            "feature_schema_version": features.schema_version,
            "latency_ms": round(result.latency_ms, 3),
        },
        "enforcement": {
            "model_enforcement": enforcement,
            "label": ENFORCEMENT_LABELS[enforcement] if enforcement else None,
            "action_capped": action_capped,
        },
        "threat_intelligence": ti,
        "policy": {
            "matched_rules": [r.as_dict() for r in block_hits + allow_hits],
            "conflicts": conflicts,
            "precedence": PRECEDENCE_TEXT,
        },
        "cache": {"hit": False, "ttl_seconds": ttl},
        "_internal": {
            "fingerprint": fingerprint,
            "features": features.values if rs.store_feature_values else None,
            "shadow": shadow,
        },
    }
    redis.set_json(cache_key, decision, ttl)
    return decision


def _shadow(result, rs: RuntimeSettings) -> dict:
    """What the trained model would have decided, recorded in monitoring mode."""
    top = sorted((e for e in result.explanations if e.get("contribution")),
                 key=lambda e: abs(e.get("contribution", 0)), reverse=True)[:SHADOW_EXPLANATIONS]
    return {
        "model_version": result.model_version,
        "risk_level": result.risk_level.value,
        "risk_score": result.risk_score,
        "score_type": result.score_type.value,
        "would_action": getattr(rs.actions, result.risk_level.value),
        "thresholds": rs.model_thresholds.model_dump(),
        "explanation_method": result.explanation_method,
        "explanations": top,
        "latency_ms": round(result.latency_ms, 3),
    }


def _unknown_decision(rs: RuntimeSettings, code: str, message: str) -> dict:
    return {
        "url": "[unparseable]",
        "hostname": None,
        "hostname_unicode": None,
        "registrable_domain": None,
        "risk_level": "unknown",
        "action": rs.actions.unknown,
        "allow_continue": rs.actions.unknown != "block",
        "decision_source": "unavailable",
        "summary": message,
        "reasons": [message],
        "detection": {"mode": "none", "label": "Not analysed", "provider_version": "", "prediction": "unknown",
                      "risk_score": None, "score_type": "none", "explanation_method": "none", "explanations": [],
                      "feature_schema_version": "", "latency_ms": 0.0, "error": code},
        "enforcement": {"model_enforcement": None, "label": None, "action_capped": False},
        "threat_intelligence": {"matched": False, "exact": False, "matches": []},
        "policy": {"matched_rules": [], "conflicts": [], "precedence": PRECEDENCE_TEXT},
        "cache": {"hit": False, "ttl_seconds": 0},
        "_internal": {"fingerprint": None, "features": None, "shadow": None},
    }


def check_and_record(db: Session, raw_url: str, device: Device | None, trigger: str, *, browser_mode: str | None = None) -> dict:
    start = time.perf_counter()
    decision = evaluate(db, raw_url)
    internal = decision.pop("_internal", {})
    verdict = Verdict(
        device_id=device.id if device else None,
        url_sanitized=decision["url"][:600],
        url_fingerprint=internal.get("fingerprint"),
        hostname=decision["hostname"],
        registrable_domain=decision["registrable_domain"],
        risk_level=decision["risk_level"],
        action=decision["action"],
        decision_source=decision["decision_source"],
        risk_score=decision["detection"]["risk_score"],
        score_type=decision["detection"]["score_type"],
        detection_mode=decision["detection"]["mode"],
        model_version=decision["detection"]["provider_version"],
        feature_schema_version=decision["detection"]["feature_schema_version"],
        summary=decision["summary"],
        explanations=decision["detection"]["explanations"],
        features=internal.get("features"),
        policy=decision["policy"],
        threat_intel=decision["threat_intelligence"],
        trigger=trigger,
        enforcement_mode=decision["enforcement"]["model_enforcement"] or "",
        action_capped=decision["enforcement"]["action_capped"],
        shadow=internal.get("shadow"),
        cached=decision["cache"]["hit"],
        browser_mode=browser_mode,
        latency_ms=round((time.perf_counter() - start) * 1000, 3),
    )
    db.add(verdict)
    db.commit()
    decision["verdict_id"] = verdict.id
    decision["checked_at"] = verdict.created_at.isoformat()
    decision["latency_ms"] = verdict.latency_ms
    decision["policy_version"] = policy_version(db)
    decision["low_risk_notice"] = "A low-risk result is not a guarantee that a website is safe." if decision["risk_level"] == "low" else None
    return decision
