from __future__ import annotations

from sqlalchemy.orm import Session

from .models import AuditLog

_SENSITIVE_KEYS = {"password", "api_key", "token", "secret", "code", "csrf"}


def _scrub(details: dict) -> dict:
    out = {}
    for k, v in details.items():
        if any(s in k.lower() for s in _SENSITIVE_KEYS):
            out[k] = "[redacted]"
        elif isinstance(v, dict):
            out[k] = _scrub(v)
        elif isinstance(v, str):
            out[k] = v[:500]
        else:
            out[k] = v
    return out


def audit(
    db: Session,
    *,
    actor_type: str,
    actor_id: str | None,
    actor_label: str = "",
    action: str,
    target_type: str = "",
    target_id: str = "",
    details: dict | None = None,
    ip: str = "",
) -> None:
    db.add(AuditLog(
        actor_type=actor_type,
        actor_id=actor_id,
        actor_label=actor_label[:254],
        action=action,
        target_type=target_type,
        target_id=str(target_id)[:64],
        details=_scrub(details or {}),
        ip=ip[:45],
    ))
