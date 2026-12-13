"""Shared helpers for the kit's scripts. Makes the kit's copy of the server's
feature code importable when a script is run from any directory."""

from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

KIT_ROOT = Path(__file__).resolve().parents[1]
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

import idna  # noqa: E402  (after the path set-up on purpose)

_DEFAULT_PORTS = {"http": 80, "https": 443}


def serving_form(url: str) -> str:
    """Approximates the address the browser extension sends to the server.

    Before a check, the extension takes the browser's own parsed form of the
    link and removes the fragment (#...) and any user name and password. The
    browser has already lower-cased the scheme and host, written international
    host names in punycode (xn--...), dropped a default port and used "/" for an
    empty path. This function does the same. It does not copy every detail of
    the browser's URL parser (for example how it percent-encodes spaces), so a
    few URLs can still differ slightly; see ML_TRAINING_HANDOVER.md.

    Input it cannot parse is returned unchanged.
    """
    text = url.strip()
    try:
        parts = urlsplit(text)
        if parts.scheme.lower() not in _DEFAULT_PORTS or not parts.hostname:
            return text
        host = parts.hostname
        if ":" in host:  # IPv6 literal
            host_out = f"[{host.lower()}]"
        else:
            try:
                host_out = idna.encode(host, uts46=True).decode("ascii")
            except idna.IDNAError:
                host_out = host.lower()
        port = parts.port
        netloc = host_out if port in (None, _DEFAULT_PORTS[parts.scheme.lower()]) else f"{host_out}:{port}"
        return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
    except ValueError:
        return text
