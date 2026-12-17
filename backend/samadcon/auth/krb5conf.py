"""Kerberos configuration for several realms at once.

``KRB5_CONFIG`` is read from the process environment, so it cannot be varied
per session — two administrators signed in to different domains share one
file. The file therefore accumulates a ``[realms]`` block per domain SAMADCON
has been pointed at, and is rewritten whenever a new one appears.

Naming the KDC explicitly is what makes an IP address work: with
``dns_lookup_kdc`` alone, Kerberos would have to resolve SRV records for a
domain the container may know nothing about.

Writes are atomic (temporary file plus rename), so a session acquiring a
ticket never reads a half-written configuration.
"""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_TICKET_LIFETIME = "10h"
DEFAULT_RENEW_LIFETIME = "7d"

# Characters that would change the file's structure rather than a value:
# a new line, a section, a block, an assignment. ConnectionTarget refuses
# anything that is not a domain name or an address long before this; this is
# the last line before the file, for whatever reaches it another way.
_STRUCTURE = frozenset(" {}=[]#;")


def _plain(value: str, what: str) -> str:
    if any(char in _STRUCTURE or ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"refusing to write {what} {value!r} into krb5.conf")
    return value


@dataclass(frozen=True)
class RealmEntry:
    realm: str
    kdcs: tuple[str, ...]

    def render(self) -> str:
        lines = [f"    {self.realm} = {{"]
        for kdc in self.kdcs:
            lines.append(f"        kdc = {kdc}")
        if self.kdcs:
            # The first KDC doubles as the password-change server; Samba DCs
            # serve kpasswd on the same host.
            lines.append(f"        admin_server = {self.kdcs[0]}")
        lines.append("    }")
        return "\n".join(lines)


class Krb5Configuration:
    """Maintains the krb5.conf shared by every session in this process."""

    MAX_REALMS = 64
    MAX_KDCS = 16

    def __init__(
        self,
        path: Path,
        *,
        ticket_lifetime: str = DEFAULT_TICKET_LIFETIME,
        renew_lifetime: str = DEFAULT_RENEW_LIFETIME,
        default_ccache_dir: Path | None = None,
    ) -> None:
        self.path = Path(path)
        self.ticket_lifetime = _plain(ticket_lifetime, "the ticket lifetime")
        self.renew_lifetime = _plain(renew_lifetime, "the renew lifetime")
        self.default_ccache_dir = default_ccache_dir
        self._realms: dict[str, RealmEntry] = {}
        self._pinned: set[str] = set()
        # Learned realms a ticket was issued in, each with the addresses it
        # was issued through, the first ones first.
        self._confirmed: dict[str, tuple[str, ...]] = {}
        self._default_realm: str | None = None
        self._lock = threading.Lock()

    # -- public API --------------------------------------------------------

    def ensure_realm(self, realm: str, kdcs: tuple[str, ...] | list[str] = ()) -> None:
        """Make sure *realm* is present, with the given KDCs.

        Called before every ticket request. Rewrites the file only when
        something actually changed.
        """
        realm = _plain(realm.strip().upper(), "the realm")
        if not realm:
            return

        entry = RealmEntry(
            realm=realm,
            kdcs=tuple(dict.fromkeys(_plain(k, "the KDC") for k in kdcs if k)),
        )

        with self._lock:
            if realm in self._pinned:
                # The operator's, with exactly the KDCs it was pinned with.
                # Whoever asked "is it pinned?" a moment before the pin still
                # arrives here with a typed address (Rowie, R-3).
                return

            existing = self._realms.get(realm)
            if existing is not None:
                # Named again is in use: the last to make room (see below).
                self._realms[realm] = self._realms.pop(realm)
                if set(entry.kdcs) <= set(existing.kdcs):
                    return  # nothing new to record

                # Keep KDCs we already knew: a second session may have reached
                # the domain through a different address.
                merged = tuple(dict.fromkeys((*existing.kdcs, *entry.kdcs)))
                entry = RealmEntry(realm=realm, kdcs=self._bounded(realm, merged))
            else:
                entry = RealmEntry(realm=realm, kdcs=self._bounded(realm, entry.kdcs))
                self._make_room()

            self._realms[realm] = entry
            if self._default_realm is None:
                self._default_realm = realm
            self._write()

        logger.info("krb5 realm registered: %s (kdc=%s)", realm, ", ".join(entry.kdcs) or "via DNS")

    def pin(self, realm: str, kdcs: tuple[str, ...] | list[str] = ()) -> None:
        """Record *realm* as the operator's, with exactly these KDCs.

        For the configured domain and for every server profile. A pinned realm
        is not counted against the bound, never makes room for another, and
        what a sign-in attempt wrote into it before is dropped (Rowie, A-5).
        """
        realm = _plain(realm.strip().upper(), "the realm")
        if not realm:
            return
        entry = RealmEntry(
            realm=realm,
            kdcs=tuple(dict.fromkeys(_plain(k, "the KDC") for k in kdcs if k))[: self.MAX_KDCS],
        )
        with self._lock:
            if realm in self._pinned and self._realms.get(realm) == entry:
                return
            self._pinned.add(realm)
            self._realms[realm] = entry
            if self._default_realm is None:
                self._default_realm = realm
            self._write()

        logger.info("krb5 realm pinned: %s (kdc=%s)", realm, ", ".join(entry.kdcs) or "via DNS")

    def confirm(self, realm: str, kdcs: tuple[str, ...] | list[str] = ()) -> None:
        """Record that a ticket was issued in *realm* through *kdcs*.

        Everything else in the table of learned realms is what a sign-in form
        sent, written before the password was checked. That alone let anyone
        who can reach the form push a realm out of the table with sixty-four
        made-up names (Rowie, R-1), and the real domain controller out of a
        realm's KDC list with sixteen made-up addresses (R-2). What is
        confirmed makes no room for what was only named:

        * a confirmed realm is not dropped, and is not counted against the
          bound on the named ones;
        * a confirmed address stays, and stays first.

        Both are bounded themselves, and what is past the bound stays "only
        named": ``MAX_REALMS`` realms, and half of ``MAX_KDCS`` addresses per
        realm — the other half is for an address not seen before, which has
        to be in the file for the first sign-in through it. The first to be
        confirmed are the ones kept, so that a later one cannot displace them.

        A ticket is not proof of a domain controller: whoever runs a KDC the
        container can reach gets one from it. It is proof of more than a
        name in a form.
        """
        realm = _plain(realm.strip().upper(), "the realm")
        if not realm:
            return
        named = tuple(dict.fromkeys(_plain(k, "the KDC") for k in kdcs if k))

        with self._lock:
            if realm in self._pinned:
                return

            known = self._confirmed.get(realm)
            if known is None and len(self._confirmed) >= self.MAX_REALMS:
                held = None  # past the bound: stays a realm that was only named
            else:
                known = known or ()
                room = self.MAX_KDCS // 2 - len(known)
                held = (*known, *[k for k in named if k not in known][: max(room, 0)])

            existing = self._realms.get(realm)
            if held is not None:
                self._confirmed[realm] = held
            elif existing is None:
                self._make_room()
            # Dropped while its ticket was being fetched: it comes back.
            merged = tuple(dict.fromkeys((*(existing.kdcs if existing else ()), *named)))
            entry = RealmEntry(realm=realm, kdcs=self._bounded(realm, merged))
            if existing == entry:
                return
            self._realms[realm] = entry
            if self._default_realm is None:
                self._default_realm = realm
            self._write()

        logger.info("krb5 realm confirmed: %s (kdc=%s)", realm, ", ".join(entry.kdcs) or "via DNS")

    def _bounded(self, realm: str, kdcs: tuple[str, ...]) -> tuple[str, ...]:
        """*kdcs* cut to the bound: the confirmed ones first, then the newest."""
        confirmed = self._confirmed.get(realm, ())
        held = tuple(k for k in confirmed if k in kdcs)
        rest = tuple(k for k in kdcs if k not in held)
        room = self.MAX_KDCS - len(held)
        return (*held, *rest[-room:])

    def pinned(self, realm: str) -> tuple[str, ...] | None:
        """The operator's KDCs for *realm*, or None if it is not the operator's."""
        realm = realm.strip().upper()
        with self._lock:
            if realm not in self._pinned:
                return None
            return self._realms[realm].kdcs

    def _make_room(self) -> None:
        """Drop the realm named longest ago, if the table is full.

        Every name a sign-in form sends ends up in the table, before anyone
        has signed in, so it is bounded (Rowie, A-5). The bound used to refuse
        the next realm — and sixty-four made-up names then closed the console
        to every domain not yet in the table, until the restart (N-1). Now the
        oldest one goes that was only named: a realm a ticket was issued in
        stays (R-1, see :meth:`confirm`).
        """
        learned = [
            name
            for name in self._realms
            if name not in self._pinned and name not in self._confirmed
        ]
        while len(learned) >= self.MAX_REALMS:
            gone = learned.pop(0)
            del self._realms[gone]
            if self._default_realm == gone:
                # Only without a configured domain, where the default is
                # simply the first realm named; the next one takes its place.
                self._default_realm = None

    def set_default_realm(self, realm: str) -> None:
        realm = _plain(realm.strip().upper(), "the realm")
        if not realm:
            return
        with self._lock:
            if self._default_realm == realm:
                return
            self._default_realm = realm
            if realm not in self._realms:
                self._realms[realm] = RealmEntry(realm=realm, kdcs=())
            self._write()

    def known_realms(self) -> list[str]:
        return sorted(self._realms)

    def environment(self) -> dict[str, str]:
        """Environment additions for a subprocess such as kinit."""
        return {"KRB5_CONFIG": str(self.path)}

    def apply_to_process(self) -> None:
        """Point this process's Kerberos library at our file.

        The Samba bindings read KRB5_CONFIG from the environment when they
        acquire a ticket, so it has to be set here rather than passed in.
        """
        os.environ["KRB5_CONFIG"] = str(self.path)

    # -- rendering ---------------------------------------------------------

    def render(self) -> str:
        lines = [
            "# Generated by SAMADCON. Edits are overwritten.",
            "[libdefaults]",
        ]
        if self._default_realm:
            lines.append(f"    default_realm = {self._default_realm}")
        lines.extend(
            [
                "    dns_lookup_realm = false",
                # Still useful as a fallback for realms reached by name.
                "    dns_lookup_kdc = true",
                "    rdns = false",
                "    forwardable = true",
                "    renewable = true",
                f"    ticket_lifetime = {self.ticket_lifetime}",
                f"    renew_lifetime = {self.renew_lifetime}",
            ]
        )
        if self.default_ccache_dir is not None:
            lines.append(f"    default_ccache_name = FILE:{self.default_ccache_dir}/default")

        if self._realms:
            lines.append("")
            lines.append("[realms]")
            for realm in sorted(self._realms):
                lines.append(self._realms[realm].render())

            lines.append("")
            lines.append("[domain_realm]")
            for realm in sorted(self._realms):
                lower = realm.lower()
                lines.append(f"    .{lower} = {realm}")
                lines.append(f"    {lower} = {realm}")

        return "\n".join(lines) + "\n"

    def _write(self) -> None:
        content = self.render()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Atomic replace: a session reading the file mid-update would
            # otherwise see a truncated configuration.
            temporary = self.path.with_suffix(f".tmp.{os.getpid()}")
            temporary.write_text(content, encoding="utf-8")
            temporary.replace(self.path)
        except OSError as exc:
            logger.error("cannot write %s: %s", self.path, exc)
            return
        self.apply_to_process()


_configuration: Krb5Configuration | None = None
_configuration_lock = threading.Lock()


def get_krb5_configuration() -> Krb5Configuration:
    global _configuration
    with _configuration_lock:
        if _configuration is None:
            from samadcon.config import get_settings

            settings = get_settings()
            _configuration = Krb5Configuration(
                settings.krb5_config,
                ticket_lifetime=settings.ticket_lifetime,
                renew_lifetime=settings.renew_lifetime,
                default_ccache_dir=settings.ccache_dir,
            )
            # A configured default realm should be usable from the first
            # request, before anyone signs in.
            if settings.realm:
                _configuration.pin(settings.realm, tuple(settings.dc_hosts))
                _configuration.set_default_realm(settings.realm)
            # The profiles' realms too: they are the operator's from the
            # start, not from the first sign-in through them (Rowie, N-1).
            for profile in settings.load_profiles():
                if not profile.realm:
                    continue  # known once someone signs in through it
                try:
                    _configuration.pin(profile.realm, tuple(profile.hosts or ()))
                except ValueError:
                    logger.warning("server profile %s: realm or host not usable", profile.id)
        return _configuration


def reset_krb5_configuration() -> None:
    """Test hook."""
    global _configuration
    with _configuration_lock:
        _configuration = None
