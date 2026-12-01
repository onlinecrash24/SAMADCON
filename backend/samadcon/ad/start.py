"""Where the console opens: SAMADCON_START_DN, resolved against the domain.

The setting may name a container relative to the domain ("OU=Staff,OU=Example")
or in full. A full DN of some other domain, or a container that does not
exist (not created yet, renamed, or a sign-in to a different domain than the
one the setting was written for), falls back to the domain root: the console
must open, and the root is where it always opened.

Each such fallback is logged, once per process: a typo in the OU's name would
otherwise look like a setting that does nothing. Once, because the session
probe resolves it again on every page load.
"""

from __future__ import annotations

import logging
from typing import Any

from samadcon.ad import write_guard

logger = logging.getLogger(__name__)

# What was already said, so the log says it once.
_logged: set[tuple[str, str, str]] = set()


def _fell_back(reason: str, configured: str, base: str, message: str, *args: Any) -> str:
    seen = (reason, configured, base)
    if seen not in _logged:
        _logged.add(seen)
        logger.warning("SAMADCON_START_DN: " + message + "; opening at %s", *args, base)
    return base


def _is_dc(component: str) -> bool:
    return component.startswith("dc=")


def resolve(conn: Any, configured: str) -> str:
    """The container to open at, as a DN within *conn*'s domain."""
    base = conn.info.base_dn
    text = (configured or "").strip()
    if not text or not base:
        return base

    key = write_guard.dn_key(text)
    base_key = write_guard.dn_key(base)
    if len(key) >= len(base_key) and key[len(key) - len(base_key) :] == base_key:
        dn = text
    elif any(_is_dc(component) for component in key):
        # A full DN, but of another domain. Expected where one setting
        # serves several domains, and said all the same.
        return _fell_back("foreign", text, base, "%s belongs to another domain", text)
    else:
        dn = f"{text},{base}"

    try:
        found = conn.exists(dn)
    except Exception:  # noqa: BLE001 — a convenience must not stop the sign-in
        return _fell_back("lookup", text, base, "%s could not be looked up", dn)
    if not found:
        return _fell_back("missing", text, base, "%s does not exist", dn)
    return dn


def domain_facts(conn: Any, configured: str) -> dict[str, Any]:
    """The domain as the session reports it, with the container to open at."""
    from dataclasses import asdict

    facts = asdict(conn.info)
    facts["start_dn"] = resolve(conn, configured)
    return facts
