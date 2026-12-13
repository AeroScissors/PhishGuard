"""URL sanitisation for persistence and logging.

Stored URLs never contain user names, passwords, fragments or query values,
and long random-looking path segments (reset tokens, session ids) are masked.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from urllib.parse import parse_qsl, quote

from .features import shannon_entropy
from .url_parsing import ParsedURL

MAX_STORED_LENGTH = 512
_TOKENISH = re.compile(r"^[A-Za-z0-9_\-.~%=+]{16,}$")


def _looks_like_secret(segment: str) -> bool:
    if len(segment) >= 32:
        return True
    if _TOKENISH.match(segment) and any(c.isdigit() for c in segment) and any(c.isalpha() for c in segment):
        return shannon_entropy(segment) >= 3.3
    return False


def sanitize_url(parsed: ParsedURL) -> str:
    segments = []
    for seg in parsed.path.split("/"):
        segments.append("[redacted]" if seg and _looks_like_secret(seg) else seg)
    path = "/".join(segments) or "/"
    out = f"{parsed.scheme}://{parsed.host}"
    if parsed.port is not None:
        out += f":{parsed.port}"
    out += path
    if parsed.query:
        keys = []
        for key, _ in parse_qsl(parsed.query, keep_blank_values=True)[:20]:
            k = key[:40]
            keys.append(f"{quote(k, safe='')}=[redacted]")
        if keys:
            out += "?" + "&".join(keys)
    if len(out) > MAX_STORED_LENGTH:
        out = out[: MAX_STORED_LENGTH - 3] + "..."
    return out


def url_fingerprint(normalized_url: str, key: bytes) -> str:
    """Keyed, non-reversible fingerprint of the full normalised URL, used for
    caching, deduplication and exact-URL matching without storing secrets."""
    return hmac.new(key, normalized_url.encode("utf-8"), hashlib.sha256).hexdigest()
