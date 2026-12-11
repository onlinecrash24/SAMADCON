"""A route that deletes one kind of thing deletes only that kind (A-15, A-21).

Reported by Rowie against 0.6.36. Three delete routes took any DN: "delete
site" and "delete zone" removed whatever lay there, with everything below it,
and "delete OU" did not ask whether it was one. The console only ever sends
the right DN — but the checks of the general delete (critical system object,
"you are deleting an administrator") do not apply on these routes, and one
variable that slips in the front end is then a subtree gone.

A-21 is the same shape: the computer route changed account flags on any
object, so disabling an administrator through it skipped the confirmation
the user route asks for.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from samadcon.ad import computers, directory, dns, ou, sacl, sites
from samadcon.core.errors import InvalidRequest

BASE = "DC=example,DC=lan"
CONFIG = f"CN=Configuration,{BASE}"
ADMIN = f"CN=Administrator,CN=Users,{BASE}"
SITE = f"CN=Branch,CN=Sites,{CONFIG}"
ZONES = f"CN=MicrosoftDNS,DC=DomainDnsZones,{BASE}"
# Not the domain's own zone: that one is refused since zones can be deleted in the console.
ZONE = f"DC=lab.test,{ZONES}"
STAFF = f"OU=Staff,{BASE}"


class Conn:
    """A directory of DN → object classes that records what is deleted."""

    info = SimpleNamespace(
        base_dn=BASE, root_domain_dn=BASE, config_dn=CONFIG, dns_domain="example.lan"
    )

    def __init__(self, **objects: list[str]) -> None:
        self.objects = {dn.lower(): classes for dn, classes in objects.items()}
        self.deleted: list[tuple[str, bool]] = []
        self.modified: list[str] = []

    def get(self, dn: str, attrs: Any = None) -> dict[str, Any] | None:
        classes = self.objects.get(dn.lower())
        if classes is None:
            return None
        # As a directory answers: with the object's name, read off its RDN.
        name = dn.split(",", 1)[0].partition("=")[2]
        return {
            "objectClass": [c.encode() for c in classes],
            "userAccountControl": [b"512"],
            "name": [name.encode()],
        }

    def exists(self, dn: str) -> bool:
        return dn.lower() in self.objects

    def search(self, *args: Any, **kwargs: Any) -> list[Any]:
        return []

    def delete(self, dn: str, recursive: bool = False) -> None:
        self.deleted.append((dn, recursive))

    def modify_attributes(self, dn: str, changes: dict[str, Any]) -> dict[str, Any]:
        self.modified.append(dn)
        return {}


def _conn() -> Conn:
    return Conn(
        **{
            ADMIN: ["top", "person", "user"],
            f"CN=Users,{BASE}": ["top", "container"],
            SITE: ["top", "site"],
            f"CN=Hidden,OU=Staff,{BASE}": ["top", "site"],
            ZONE: ["top", "dnsZone"],
            f"DC=rootdnsservers,{ZONES}": ["top", "dnsZone"],
            f"DC=stray.lan,OU=Staff,{BASE}": ["top", "dnsZone"],
            STAFF: ["top", "organizationalUnit"],
            f"CN=PC1,CN=Computers,{BASE}": ["top", "person", "user", "computer"],
        }
    )


@pytest.fixture(autouse=True)
def quiet_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sites, "list_servers", lambda conn, dn: [])
    monkeypatch.setattr(sites, "list_subnets", lambda conn: [])
    monkeypatch.setattr(sacl, "read_sddl", lambda conn, dn: "")
    monkeypatch.setattr(sacl, "is_delete_protected", lambda sddl: False)
    monkeypatch.setattr(
        directory,
        "delete_object",
        lambda conn, dn, recursive=False, confirm_admin=False: conn.delete(dn, recursive),
    )


# --- sites ----------------------------------------------------------------


@pytest.mark.parametrize("dn", [ADMIN, f"CN=Users,{BASE}", STAFF, f"CN=Hidden,OU=Staff,{BASE}"])
def test_delete_site_deletes_nothing_but_a_site(dn: str) -> None:
    conn = _conn()
    with pytest.raises(InvalidRequest) as refused:
        sites.delete_site(conn, dn)
    assert refused.value.code == "not_a_site"
    assert conn.deleted == []


def test_a_site_is_deleted_as_before() -> None:
    conn = _conn()
    sites.delete_site(conn, SITE.lower())  # the directory does not mind the case
    assert len(conn.deleted) == 1


# --- zones ----------------------------------------------------------------


@pytest.mark.parametrize("dn", [ADMIN, STAFF, f"DC=stray.lan,OU=Staff,{BASE}"])
def test_delete_zone_deletes_nothing_but_a_zone(dn: str) -> None:
    conn = _conn()
    with pytest.raises(InvalidRequest) as refused:
        dns.delete_zone(conn, dn)
    assert refused.value.code == "not_a_dns_zone"
    assert conn.deleted == []


def test_a_system_zone_is_recognised_however_it_is_spelled() -> None:
    conn = _conn()
    with pytest.raises(InvalidRequest) as refused:
        dns.delete_zone(conn, f"DC=rootdnsservers,{ZONES}")
    assert refused.value.code == "system_zone"
    assert conn.deleted == []


def test_a_zone_is_deleted_as_before() -> None:
    conn = _conn()
    dns.delete_zone(conn, ZONE)
    assert conn.deleted == [(ZONE, True)]


# --- organizational units -------------------------------------------------


@pytest.mark.parametrize("dn", [ADMIN, f"CN=Users,{BASE}", SITE])
def test_delete_ou_deletes_nothing_but_an_ou(dn: str) -> None:
    conn = _conn()
    with pytest.raises(InvalidRequest) as refused:
        ou.delete_ou(conn, dn, recursive=True)
    assert refused.value.code == "not_an_ou"
    assert conn.deleted == []


def test_an_ou_is_deleted_as_before() -> None:
    conn = _conn()
    ou.delete_ou(conn, STAFF, recursive=True)
    assert conn.deleted == [(STAFF, True)]


# --- computers (A-21) -----------------------------------------------------


def test_the_computer_route_does_not_disable_a_user(monkeypatch: pytest.MonkeyPatch) -> None:
    from samadcon.ad import users

    touched: list[str] = []
    monkeypatch.setattr(users, "_set_uac", lambda conn, dn, value: touched.append(dn))
    conn = _conn()

    with pytest.raises(InvalidRequest) as refused:
        computers.update_computer(
            conn, ADMIN, attributes={"description": "x"}, flags={"account_disabled": True}
        )

    assert refused.value.code == "not_a_computer"
    assert touched == [] and conn.modified == []


def test_a_computer_is_still_updated(monkeypatch: pytest.MonkeyPatch) -> None:
    from samadcon.ad import users

    touched: list[str] = []
    monkeypatch.setattr(users, "_set_uac", lambda conn, dn, value: touched.append(dn))
    conn = _conn()
    pc = f"CN=PC1,CN=Computers,{BASE}"

    computers.update_computer(conn, pc, flags={"account_disabled": True})

    assert touched == [pc]
