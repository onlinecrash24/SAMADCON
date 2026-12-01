"""Where the console opens: SAMADCON_START_DN, resolved against the domain.

The setting may name a container relative to the domain ("OU=Staff,OU=Example")
or in full. A full DN of some other domain, or a container that does not
exist (not created yet, renamed, or a sign-in to a different domain than the
one the setting was written for), falls back to the domain root: the console
must open, and the root is where it always opened.
"""

from __future__ import annotations

from typing import Any

from samadcon.ad import write_guard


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
        # A full DN, but of another domain.
        return base
    else:
        dn = f"{text},{base}"

    try:
        return dn if conn.exists(dn) else base
    except Exception:  # noqa: BLE001 — a convenience must not stop the sign-in
        return base


def domain_facts(conn: Any, configured: str) -> dict[str, Any]:
    """The domain as the session reports it, with the container to open at."""
    from dataclasses import asdict

    facts = asdict(conn.info)
    facts["start_dn"] = resolve(conn, configured)
    return facts
